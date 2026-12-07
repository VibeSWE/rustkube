// test-client-libs-polyglot driver: official C# client (KubernetesClient).
//
// Runs the shared step list (run_polyglot.REQUIRED_STEPS) against --kubeconfig and writes an
// rk-client-libs-polyglot-result/v1 JSON file to --result-out. Exit 0 when no step failed,
// 1 when a step failed, 2 when the driver could not run.
using System.Diagnostics;
using System.Net.Http.Headers;
using System.Reflection;
using System.Text;
using System.Text.Json;
using k8s;
using k8s.Autorest;
using k8s.Models;

namespace RustKube.Polyglot;

internal sealed class StepFailed(string message) : Exception(message);

internal sealed class Skipped(string message) : Exception(message);

internal sealed class RawHttpError(int code, string body) : Exception($"HTTP {code}: {body}")
{
    public int Code { get; } = code;
    public string Body { get; } = body;
}

internal static class Program
{
    private const string Schema = "rk-client-libs-polyglot-result/v1";
    private const string Lang = "csharp";
    private const string Manager = "rk-polyglot-" + Lang;
    private const string RunLabel = "polyglot.rustkube.dev/run-id";
    // Per-run secret from the orchestrator (env, never argv): proves at cleanup that this run created the namespace.
    private const string NonceLabel = "polyglot.rustkube.dev/run-nonce";
    private const string NonceEnv = "RKPG_NAMESPACE_NONCE";
    private const string RbacSa = "rkpg-noperm";
    private const string NsPrefix = "rkpg-";
    private const int MaxListPages = 10;
    private const string Merge = "application/merge-patch+json";
    private const string Strategic = "application/strategic-merge-patch+json";
    private const string Apply = "application/apply-patch+yaml";
    private static readonly HashSet<int> PendingCodes = [405, 406, 415, 501];
    private static readonly HashSet<string> Endpoint404Steps = ["openapi_v3", "pod_logs", "pod_exec", "rbac_forbidden"];

    private static readonly Dictionary<string, string> Args = new();
    private static bool skipPodIo;
    private static KubernetesClientConfiguration config = null!;
    private static Kubernetes client = null!;
    private static HttpClient raw = null!;
    private static string ns = "";
    private static string runId = "";
    private static string expectedRbacUser = "";
    private static bool nsCreated;
    private static string? nsUid;
    private static string nsFailReason = "";

    private static string RequireOwnedNamespace()
    {
        if (!nsCreated || string.IsNullOrEmpty(nsUid))
        {
            throw new StepFailed($"aborted: namespace_create did not create namespace {ns} ({(string.IsNullOrEmpty(nsFailReason) ? "not created" : nsFailReason)})");
        }
        return nsUid;
    }

    internal static Uri ValidateServerRelativeUrl(string baseServer, string rel)
    {
        Check(!string.IsNullOrEmpty(rel), "serverRelativeURL is empty");
        foreach (var ch in rel)
        {
            Check(ch > 0x20 && ch != 0x7f && ch != '\\', $"serverRelativeURL contains illegal characters: {rel}");
        }
        Check(rel.StartsWith('/') && !rel.StartsWith("//", StringComparison.Ordinal),
            $"serverRelativeURL must start with single '/': {rel}");
        var qIdx = rel.IndexOf('?');
        var pathPart = qIdx >= 0 ? rel[..qIdx] : rel;
        Check(!pathPart.Contains("://", StringComparison.Ordinal) && !rel.Contains('#'),
            $"serverRelativeURL must not set scheme or fragment: {rel}");
        Check(Uri.TryCreate(rel, UriKind.Relative, out _),
            $"serverRelativeURL must be relative without scheme/authority: {rel}");
        var cleanBase = baseServer.TrimEnd('/');
        Check(Uri.TryCreate(cleanBase, UriKind.Absolute, out var baseUri)
            && (baseUri.Scheme == Uri.UriSchemeHttps || baseUri.Scheme == Uri.UriSchemeHttp)
            && !string.IsNullOrEmpty(baseUri.Host),
            $"invalid base server URL: {baseServer}");
        var originUri = new Uri(baseUri!.GetLeftPart(UriPartial.Authority));
        var originResolved = new Uri(originUri, rel);
        var concatResolved = new Uri(cleanBase + rel);
        foreach (var resolved in new[] { originResolved, concatResolved })
        {
            Check(
                string.Equals(resolved.Scheme, baseUri.Scheme, StringComparison.OrdinalIgnoreCase)
                && string.Equals(resolved.Host, baseUri.Host, StringComparison.OrdinalIgnoreCase)
                && resolved.Port == baseUri.Port
                && string.IsNullOrEmpty(resolved.UserInfo)
                && string.IsNullOrEmpty(resolved.Fragment),
                $"serverRelativeURL {rel} resolved to different origin {resolved.GetLeftPart(UriPartial.Authority)} (expected {originUri.GetLeftPart(UriPartial.Authority)})");
        }
        return concatResolved;
    }

    private static void Check(bool cond, string msg)
    {
        if (!cond)
        {
            throw new StepFailed(msg);
        }
    }

    private static string Now() => DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ");

    private static Dictionary<string, object?> Ev(params object?[] kv)
    {
        var d = new Dictionary<string, object?>();
        for (var i = 0; i + 1 < kv.Length; i += 2)
        {
            d[(string)kv[i]!] = kv[i + 1];
        }
        return d;
    }

    private static (int? Code, JsonElement? Body) ParseErrorBody(Exception e)
    {
        string? body = null;
        int? code = null;
        if (e is HttpOperationException h && h.Response != null)
        {
            code = (int)h.Response.StatusCode;
            body = h.Response.Content;
        }
        else if (e is RawHttpError r)
        {
            code = r.Code;
            body = r.Body;
        }
        if (!string.IsNullOrEmpty(body))
        {
            try
            {
                using var doc = JsonDocument.Parse(body);
                if (doc.RootElement.ValueKind == JsonValueKind.Object)
                {
                    return (code, doc.RootElement.Clone());
                }
            }
            catch (JsonException)
            {
            }
        }
        return (code, null);
    }

    private static (int? Code, string? Reason) HttpError(Exception e)
    {
        var (code, body) = ParseErrorBody(e);
        string? reason = null;
        if (body is JsonElement obj && obj.TryGetProperty("reason", out var rs) && rs.ValueKind == JsonValueKind.String)
        {
            reason = rs.GetString();
        }
        return (code, reason);
    }

    private static V1ObjectMeta Meta(string name, params string[] labels)
    {
        var l = new Dictionary<string, string> { [RunLabel] = runId };
        for (var i = 0; i + 1 < labels.Length; i += 2)
        {
            l[labels[i]] = labels[i + 1];
        }
        return new V1ObjectMeta { Name = name, Labels = l };
    }

    private static bool SameData(IDictionary<string, string>? got, params string[] kv)
    {
        var want = new Dictionary<string, string>();
        for (var i = 0; i + 1 < kv.Length; i += 2)
        {
            want[kv[i]] = kv[i + 1];
        }
        return got != null && got.Count == want.Count && want.All(p => got.TryGetValue(p.Key, out var v) && v == p.Value);
    }

    private static string? Get(IDictionary<string, string>? d, string key) => d != null && d.TryGetValue(key, out var v) ? v : null;

    private static string Describe(IDictionary<string, string>? d) =>
        d == null ? "null" : "{" + string.Join(",", d.Select(p => $"{p.Key}={p.Value}")) + "}";

    /// <summary>Raw request through the client's own TLS handler (for OpenAPI and the namespace delete).</summary>
    private static async Task<JsonElement> RawAsync(HttpMethod method, string pathAndQuery, object? jsonBody = null)
    {
        var uri = ValidateServerRelativeUrl(config.Host, pathAndQuery);
        using var req = new HttpRequestMessage(method, uri);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (!string.IsNullOrEmpty(config.AccessToken))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", config.AccessToken);
        }
        if (jsonBody != null)
        {
            req.Content = new StringContent(JsonSerializer.Serialize(jsonBody), Encoding.UTF8, "application/json");
        }
        using var resp = await raw.SendAsync(req);
        var body = await resp.Content.ReadAsStringAsync();
        if ((int)resp.StatusCode >= 400)
        {
            throw new RawHttpError((int)resp.StatusCode, body);
        }
        using var doc = JsonDocument.Parse(string.IsNullOrEmpty(body) ? "{}" : body);
        return doc.RootElement.Clone();
    }

    private static Task<V1ConfigMap> Patch(string name, string json, V1Patch.PatchType type, bool apply = false) =>
        client.CoreV1.PatchNamespacedConfigMapAsync(new V1Patch(json, type), name, ns,
            fieldManager: apply ? Manager : null, force: apply ? true : null);

    private static async Task<(string Type, V1ConfigMap Obj)> WatchFor(string rv, string sel, string name)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var events = client.CoreV1.WatchListNamespacedConfigMapAsync(ns, labelSelector: sel, resourceVersion: rv,
            timeoutSeconds: 20, cancellationToken: cts.Token);
        await foreach (var (type, item) in events)
        {
            if (item?.Metadata?.Name == name)
            {
                cts.Cancel();
                return (type.ToString().ToUpperInvariant(), item);
            }
        }
        throw new StepFailed($"watch from rv {rv} ended without an event for {name}");
    }

    private static async Task<Dictionary<string, object?>> Version()
    {
        var v = await client.Version.GetCodeAsync();
        return Ev("gitCommit", v.GitCommit, "compiler", v.Compiler, "gitVersion", v.GitVersion);
    }

    private static async Task<Dictionary<string, object?>> Discovery()
    {
        var core = await client.Core.GetAPIVersionsAsync();
        var groups = await client.Apis.GetAPIVersionsAsync();
        var res = await client.CoreV1.GetAPIResourcesAsync();
        var apps = await client.AppsV1.GetAPIResourcesAsync();
        var coreV1 = core.Versions?.Contains("v1") == true;
        var hasApps = groups.Groups?.Any(g => g.Name == "apps") == true;
        var hasCm = res.Resources?.Any(r => r.Name == "configmaps") == true;
        var hasDeploy = apps.Resources?.Any(r => r.Name == "deployments") == true;
        Check(coreV1 && hasApps && hasCm, "discovery incomplete");
        return Ev("has_core_v1", coreV1, "has_apps", hasApps, "has_configmaps", hasCm, "has_deployments", hasDeploy,
            "group_count", groups.Groups?.Count ?? 0);
    }

    private static async Task<Dictionary<string, object?>> OpenApi()
    {
        var index = await RawAsync(HttpMethod.Get, "/openapi/v3");
        Check(index.TryGetProperty("paths", out var paths) && paths.TryGetProperty("api/v1", out var v1)
            && v1.TryGetProperty("serverRelativeURL", out var rel) && !string.IsNullOrEmpty(rel.GetString()),
            "openapi/v3 index has no api/v1 entry");
        var doc = await RawAsync(HttpMethod.Get, index.GetProperty("paths").GetProperty("api/v1").GetProperty("serverRelativeURL").GetString()!);
        var ok = doc.TryGetProperty("components", out var comps) && comps.TryGetProperty("schemas", out var schemas)
            && schemas.TryGetProperty("io.k8s.api.core.v1.ConfigMap", out var cm) && cm.TryGetProperty("properties", out var props)
            && props.TryGetProperty("data", out _);
        Check(ok, "ConfigMap schema missing from /openapi/v3/api/v1");
        return Ev("paths", index.GetProperty("paths").EnumerateObject().Count(), "configmap_schema", ok);
    }

    private static async Task<Dictionary<string, object?>> NsCreate()
    {
        var nonce = Environment.GetEnvironmentVariable(NonceEnv);
        Check(!string.IsNullOrEmpty(nonce),
            $"{NonceEnv} is not set: refusing to create a namespace the orchestrator could not prove this run owns");
        using var resp = await client.CoreV1.CreateNamespaceWithHttpMessagesAsync(
            new V1Namespace { Metadata = Meta(ns, "polyglot.rustkube.dev/lang", Lang, NonceLabel, nonce!) });
        var status = (int)resp.Response.StatusCode;
        var created = resp.Body;
        var uid = created?.Metadata?.Uid;
        var labels = created?.Metadata?.Labels;
        // Positive creation evidence BEFORE any namespaced write: only 201 Created proves THIS POST created it (a 200
        // may hand back an existing namespace), and the returned object must carry OUR run's nonce label.
        Check(status == 201, $"namespace create answered HTTP {status}, not 201 Created: refusing to adopt {ns}");
        Check(created?.Metadata?.Name == ns && !string.IsNullOrWhiteSpace(uid), "namespace create returned no uid");
        Check(Get(labels, NonceLabel) == nonce && Get(labels, RunLabel) == runId,
            $"namespace {ns} returned by create does not carry this run's nonce label: refusing to adopt it");
        nsCreated = true;
        nsUid = uid;
        return Ev("namespace", created!.Metadata!.Name, "uid", uid, "http_status", status, "nonce_label_verified", true);
    }

    private static async Task<Dictionary<string, object?>> Crud()
    {
        RequireOwnedNamespace();
        var created = await client.CoreV1.CreateNamespacedConfigMapAsync(new V1ConfigMap
        {
            Metadata = Meta("crud", "polyglot.rustkube.dev/crud", "1"),
            Data = new Dictionary<string, string> { ["a"] = "1" },
        }, ns);
        var got = await client.CoreV1.ReadNamespacedConfigMapAsync("crud", ns);
        Check(SameData(got.Data, "a", "1"), $"read back data {Describe(got.Data)}");
        got.Data = new Dictionary<string, string> { ["a"] = "2" };
        var updated = await client.CoreV1.ReplaceNamespacedConfigMapAsync(got, "crud", ns);
        Check(SameData(updated.Data, "a", "2"), $"replace returned {Describe(updated.Data)}");
        Check(updated.Metadata.ResourceVersion != created.Metadata.ResourceVersion, "resourceVersion unchanged by update");
        var list = await client.CoreV1.ListNamespacedConfigMapAsync(ns, labelSelector: "polyglot.rustkube.dev/crud=1");
        Check(list.Items.Count == 1 && list.Items[0].Metadata.Name == "crud", $"label-selected list returned {list.Items.Count}");
        await client.CoreV1.DeleteNamespacedConfigMapAsync("crud", ns);
        int? code = null;
        try
        {
            await client.CoreV1.ReadNamespacedConfigMapAsync("crud", ns);
        }
        catch (HttpOperationException e)
        {
            code = HttpError(e).Code;
        }
        Check(code == 404, $"read after delete returned {code}");
        return Ev("created_rv", created.Metadata.ResourceVersion, "updated_rv", updated.Metadata.ResourceVersion, "deleted", true);
    }

    private static async Task<Dictionary<string, object?>> NotFound()
    {
        RequireOwnedNamespace();
        try
        {
            await client.CoreV1.ReadNamespacedConfigMapAsync("rkpg-does-not-exist", ns);
        }
        catch (HttpOperationException e)
        {
            var (httpCode, bodyOpt) = ParseErrorBody(e);
            string? apiVersion = null, kind = null, statusField = null, reason = null;
            int? bodyCode = null;
            if (bodyOpt is JsonElement body)
            {
                if (body.TryGetProperty("apiVersion", out var av) && av.ValueKind == JsonValueKind.String) apiVersion = av.GetString();
                if (body.TryGetProperty("kind", out var k) && k.ValueKind == JsonValueKind.String) kind = k.GetString();
                if (body.TryGetProperty("status", out var sf) && sf.ValueKind == JsonValueKind.String) statusField = sf.GetString();
                if (body.TryGetProperty("reason", out var r) && r.ValueKind == JsonValueKind.String) reason = r.GetString();
                if (body.TryGetProperty("code", out var c) && c.ValueKind == JsonValueKind.Number && c.TryGetInt32(out var ci)) bodyCode = ci;
            }
            Check(
                httpCode == 404 && apiVersion == "v1" && kind == "Status" && statusField == "Failure"
                && reason == "NotFound" && bodyCode == 404,
                $"expected full 404 NotFound Status, got http={httpCode} apiVersion={apiVersion} kind={kind} status={statusField} reason={reason} code={bodyCode}");
            return Ev("status", httpCode, "apiVersion", apiVersion, "kind", kind,
                "status_field", statusField, "reason", reason, "code", bodyCode);
        }
        throw new StepFailed("read of a missing configmap succeeded");
    }

    private static async Task<Dictionary<string, object?>> Pagination()
    {
        RequireOwnedNamespace();
        for (var i = 0; i < 5; i++)
        {
            await client.CoreV1.CreateNamespacedConfigMapAsync(new V1ConfigMap
            {
                Metadata = Meta($"page-{i}", "polyglot.rustkube.dev/page", "1"),
                Data = new Dictionary<string, string> { ["i"] = i.ToString() },
            }, ns);
        }
        var names = new List<string>();
        var pages = 0;
        string? token = null;
        while (pages < MaxListPages)
        {
            var page = await client.CoreV1.ListNamespacedConfigMapAsync(ns, continueParameter: token,
                labelSelector: "polyglot.rustkube.dev/page=1", limit: 2);
            pages++;
            Check(page.Items.Count <= 2, $"page of {page.Items.Count} items exceeds limit 2");
            names.AddRange(page.Items.Select(c => c.Metadata.Name));
            token = page.Metadata?.ContinueProperty;
            if (string.IsNullOrEmpty(token))
            {
                break;
            }
        }
        Check(string.IsNullOrEmpty(token), $"pagination hit page cap ({MaxListPages}) with non-empty continue token");
        names.Sort(StringComparer.Ordinal);
        Check(names.SequenceEqual(Enumerable.Range(0, 5).Select(i => $"page-{i}")), $"paginated names {string.Join(",", names)}");
        return Ev("pages", pages, "items", names.Count, "terminated", true);
    }

    private static async Task<Dictionary<string, object?>> WatchResume()
    {
        RequireOwnedNamespace();
        const string sel = "polyglot.rustkube.dev/watch=1";
        var rv0 = (await client.CoreV1.ListNamespacedConfigMapAsync(ns, labelSelector: sel)).Metadata.ResourceVersion;
        await client.CoreV1.CreateNamespacedConfigMapAsync(new V1ConfigMap
        {
            Metadata = Meta("watched", "polyglot.rustkube.dev/watch", "1"),
            Data = new Dictionary<string, string> { ["v"] = "1" },
        }, ns);
        var first = await WatchFor(rv0, sel, "watched");
        var rv1 = first.Obj.Metadata.ResourceVersion;
        Check(first.Type == "ADDED" && !string.IsNullOrEmpty(rv1), $"first watch event {first.Type}");
        await Patch("watched", "{\"data\":{\"v\":\"2\"}}", V1Patch.PatchType.MergePatch);
        var resumed = await WatchFor(rv1, sel, "watched");
        Check(resumed.Type == "MODIFIED" && Get(resumed.Obj.Data, "v") == "2", $"resumed watch from rv {rv1} saw {resumed.Type}");
        return Ev("list_rv", rv0, "first_event_type", first.Type, "resume_from_rv", rv1, "resumed_event_type", resumed.Type);
    }

    private static async Task<Dictionary<string, object?>> PatchMerge()
    {
        RequireOwnedNamespace();
        await client.CoreV1.CreateNamespacedConfigMapAsync(new V1ConfigMap
        {
            Metadata = Meta("patched"),
            Data = new Dictionary<string, string> { ["a"] = "1", ["b"] = "2" },
        }, ns);
        var outp = await Patch("patched", "{\"data\":{\"b\":null,\"c\":\"3\"}}", V1Patch.PatchType.MergePatch);
        Check(SameData(outp.Data, "a", "1", "c", "3"), $"merge patch result {Describe(outp.Data)}");
        return Ev("content_type", Merge, "verified", true);
    }

    private static async Task<Dictionary<string, object?>> PatchStrategic()
    {
        RequireOwnedNamespace();
        var outp = await Patch("patched", "{\"data\":{\"a\":null,\"d\":\"4\"},\"metadata\":{\"labels\":{\"smp\":\"yes\"}}}",
            V1Patch.PatchType.StrategicMergePatch);
        Check(SameData(outp.Data, "c", "3", "d", "4") && Get(outp.Metadata.Labels, "smp") == "yes",
            $"strategic patch result {Describe(outp.Data)}");
        return Ev("content_type", Strategic, "verified", true);
    }

    private static async Task<Dictionary<string, object?>> ApplyStep()
    {
        RequireOwnedNamespace();
        var body = "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"applied\",\"namespace\":\"" + ns
            + "\"},\"data\":{\"k\":\"%V%\"}}";
        await Patch("applied", body.Replace("%V%", "v1"), V1Patch.PatchType.ApplyPatch, apply: true);
        var outp = await Patch("applied", body.Replace("%V%", "v2"), V1Patch.PatchType.ApplyPatch, apply: true);
        Check(Get(outp.Data, "k") == "v2", $"apply result {Describe(outp.Data)}");
        var mine = outp.Metadata.ManagedFields?.FirstOrDefault(m => m.Manager == Manager);
        Check(mine != null && mine.Operation == "Apply",
            "managedFields lack an Apply entry for " + Manager + ": "
            + string.Join(",", (outp.Metadata.ManagedFields ?? []).Select(m => $"{m.Manager}/{m.Operation}")));
        return Ev("content_type", Apply, "manager", Manager, "operation", mine!.Operation);
    }

    private static async Task<Dictionary<string, object?>> Rbac()
    {
        RequireOwnedNamespace();
        var path = Args.GetValueOrDefault("--restricted-kubeconfig", "");
        Check(!string.IsNullOrEmpty(path), "orchestrator supplied no restricted kubeconfig");
        using var restricted = new Kubernetes(KubernetesClientConfiguration.BuildConfigFromConfigFile(path));
        var ssr = await restricted.AuthenticationV1.CreateSelfSubjectReviewAsync(new V1SelfSubjectReview
        {
            ApiVersion = "authentication.k8s.io/v1",
            Kind = "SelfSubjectReview",
        });
        var username = ssr?.Status?.UserInfo?.Username;
        Check(username == expectedRbacUser && username != "system:anonymous",
            $"SelfSubjectReview returned user={username}, expected {expectedRbacUser}");
        try
        {
            await restricted.CoreV1.ListNamespacedSecretAsync(ns);
        }
        catch (HttpOperationException e)
        {
            var (code, bodyOpt) = ParseErrorBody(e);
            string? reason = null;
            var msg = "";
            if (bodyOpt is JsonElement body)
            {
                if (body.TryGetProperty("reason", out var r) && r.ValueKind == JsonValueKind.String) reason = r.GetString();
                if (body.TryGetProperty("message", out var m) && m.ValueKind == JsonValueKind.String) msg = m.GetString() ?? "";
            }
            var namesUser = msg.Contains(expectedRbacUser, StringComparison.Ordinal)
                && !msg.Contains("system:anonymous", StringComparison.Ordinal);
            Check(code == 403 && reason == "Forbidden", $"restricted list secrets returned {code} {reason}");
            Check(namesUser, $"403 Forbidden message did not identify {expectedRbacUser}: {msg}");
            return Ev("status", code, "reason", reason, "authenticated", true,
                "username", username, "message_names_user", true);
        }
        throw new StepFailed("RBAC not enforced: restricted identity listed secrets");
    }

    private static async Task<Dictionary<string, object?>> PodLogs()
    {
        if (skipPodIo)
        {
            throw new Skipped("--skip-pod-io");
        }
        RequireOwnedNamespace();
        var marker = $"rk-polyglot-log-{Lang}-{runId}";
        await client.CoreV1.CreateNamespacedPodAsync(new V1Pod
        {
            Metadata = Meta("io"),
            Spec = new V1PodSpec
            {
                RestartPolicy = "Never",
                TerminationGracePeriodSeconds = 0,
                Containers = [new V1Container { Name = "c", Image = Args["--pod-image"], Command = ["sh", "-c", $"echo {marker}; exec sleep 3600"] }],
            },
        }, ns);
        var deadline = Stopwatch.StartNew();
        var timeout = TimeSpan.FromSeconds(double.Parse(Args.GetValueOrDefault("--pod-timeout", "180")!, System.Globalization.CultureInfo.InvariantCulture));
        string? phase = null;
        while (deadline.Elapsed < timeout)
        {
            phase = (await client.CoreV1.ReadNamespacedPodAsync("io", ns)).Status?.Phase;
            if (phase == "Running")
            {
                break;
            }
            await Task.Delay(1000);
        }
        Check(phase == "Running", $"pod phase {phase}");
        var text = "";
        for (var i = 0; i < 30; i++)
        {
            await using var s = await client.CoreV1.ReadNamespacedPodLogAsync("io", ns, container: "c");
            using var reader = new StreamReader(s);
            text = await reader.ReadToEndAsync();
            if (text.Contains(marker))
            {
                return Ev("marker_found", true);
            }
            await Task.Delay(1000);
        }
        throw new StepFailed($"log marker missing; got {text}");
    }

    private static async Task<Dictionary<string, object?>> PodExec()
    {
        if (skipPodIo)
        {
            throw new Skipped("--skip-pod-io");
        }
        RequireOwnedNamespace();
        var marker = $"rk-polyglot-exec-{Lang}-{runId}";
        var stdoutText = "";
        var stderrText = "";
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        var exit = await client.NamespacedPodExecAsync("io", ns, "c", ["sh", "-c", $"echo {marker}"], false,
            async (stdin, stdout, stderr) =>
            {
                using var ro = new StreamReader(stdout);
                using var re = new StreamReader(stderr);
                var tOut = ro.ReadToEndAsync(cts.Token);
                var tErr = re.ReadToEndAsync(cts.Token);
                stdoutText = await tOut;
                stderrText = await tErr;
            }, cts.Token);
        Check(exit == 0, $"exec exited with code {exit} (stdout={stdoutText}, stderr={stderrText})");
        Check(stdoutText.Contains(marker, StringComparison.Ordinal),
            $"exec marker missing from stdout (stdout={stdoutText}, stderr={stderrText})");
        return Ev("marker_found", true, "exit_code", exit);
    }

    private static async Task<Dictionary<string, object?>> NsDelete()
    {
        var uid = RequireOwnedNamespace();
        var live = await client.CoreV1.ReadNamespaceAsync(ns);
        var liveUid = live.Metadata?.Uid;
        var liveLabel = Get(live.Metadata?.Labels, RunLabel);
        Check(liveUid == uid, $"refusing to delete namespace {ns}: live uid {liveUid} != created uid {uid}");
        Check(liveLabel == runId, $"refusing to delete namespace {ns}: run label {liveLabel} != {runId}");
        var delOpts = new
        {
            apiVersion = "v1",
            kind = "DeleteOptions",
            preconditions = new { uid },
        };
        // Raw call: the API returns the Namespace (status object) where the generated return type is V1Status.
        var body = await RawAsync(HttpMethod.Delete, "/api/v1/namespaces/" + Uri.EscapeDataString(ns), delOpts);
        return Ev("namespace", ns, "uid", uid, "accepted", true, "kind", body.TryGetProperty("kind", out var k) ? k.GetString() : null);
    }

    private static async Task<int> Main(string[] argv)
    {
        try
        {
            for (var i = 0; i < argv.Length; i++)
            {
                if (argv[i] == "--skip-pod-io")
                {
                    skipPodIo = true;
                }
                else if (argv[i].StartsWith("--", StringComparison.Ordinal) && i + 1 < argv.Length)
                {
                    Args[argv[i]] = argv[++i];
                }
                else
                {
                    throw new ArgumentException($"bad argument {argv[i]}");
                }
            }
            foreach (var k in new[] { "--kubeconfig", "--namespace", "--run-id", "--result-out", "--pod-image" })
            {
                if (!Args.ContainsKey(k))
                {
                    throw new ArgumentException($"missing {k}");
                }
            }
            ns = Args["--namespace"];
            runId = Args["--run-id"];
            expectedRbacUser = $"system:serviceaccount:{NsPrefix}rbac-{runId}:{RbacSa}";
            config = KubernetesClientConfiguration.BuildConfigFromConfigFile(Args["--kubeconfig"]);
            client = new Kubernetes(config);
            raw = client.HttpClient;

            var version = typeof(Kubernetes).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion?.Split('+')[0];
            var result = new Dictionary<string, object?>
            {
                ["schema"] = Schema,
                ["lang"] = Lang,
                ["client_library"] = "KubernetesClient",
                ["client_version"] = version,
                ["runtime"] = $".NET {Environment.Version}",
                ["namespace"] = ns,
                ["run_id"] = runId,
                ["started_at"] = Now(),
            };
            var steps = new List<Dictionary<string, object?>>();
            result["steps"] = steps;
            var plan = new (string Name, Func<Task<Dictionary<string, object?>>> Run)[]
            {
                ("version", Version), ("discovery", Discovery), ("openapi_v3", OpenApi), ("namespace_create", NsCreate),
                ("configmap_crud", Crud), ("not_found_status", NotFound), ("list_pagination", Pagination),
                ("watch_resume", WatchResume), ("patch_merge", PatchMerge), ("patch_strategic", PatchStrategic),
                ("patch_apply", ApplyStep), ("rbac_forbidden", Rbac), ("pod_logs", PodLogs), ("pod_exec", PodExec),
                ("namespace_delete", NsDelete),
            };
            var failed = false;
            foreach (var (name, run) in plan)
            {
                var sw = Stopwatch.StartNew();
                var rec = new Dictionary<string, object?> { ["name"] = name, ["status"] = "pass", ["detail"] = "" };
                try
                {
                    rec["evidence"] = await run();
                }
                catch (Skipped s)
                {
                    rec["status"] = "skipped";
                    rec["detail"] = s.Message;
                    rec["evidence"] = Ev();
                }
                catch (Exception e)
                {
                    var (code, reason) = HttpError(e);
                    var pending = code is int c && (PendingCodes.Contains(c) || (c == 404 && Endpoint404Steps.Contains(name) && reason != "NotFound"));
                    rec["status"] = pending ? "pending" : "fail";
                    var msg = e is StepFailed ? e.Message : $"{e.GetType().Name}: {e.Message}";
                    rec["detail"] = msg.Length > 800 ? msg[..800] : msg;
                    rec["evidence"] = Ev("http_status", code, "reason", reason);
                    failed |= !pending;
                    if (name == "namespace_create")
                    {
                        nsFailReason = code is int sc ? $"HTTP {sc} {reason}" : msg;
                    }
                }
                rec["elapsed_ms"] = sw.ElapsedMilliseconds;
                steps.Add(rec);
            }
            result["finished_at"] = Now();
            await File.WriteAllTextAsync(Args["--result-out"], JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true }) + "\n");
            return failed ? 1 : 0;
        }
        catch (Exception e)
        {
            await Console.Error.WriteLineAsync(e.ToString());
            return 2;
        }
    }
}
