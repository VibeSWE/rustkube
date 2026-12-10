package dev.rustkube.polyglot;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.reflect.TypeToken;
import io.kubernetes.client.Exec;
import io.kubernetes.client.custom.V1Patch;
import io.kubernetes.client.openapi.ApiClient;
import io.kubernetes.client.openapi.ApiException;
import io.kubernetes.client.openapi.ApiResponse;
import io.kubernetes.client.openapi.Pair;
import io.kubernetes.client.openapi.apis.ApisApi;
import io.kubernetes.client.openapi.apis.AppsV1Api;
import io.kubernetes.client.openapi.apis.AuthenticationV1Api;
import io.kubernetes.client.openapi.apis.CoreApi;
import io.kubernetes.client.openapi.apis.CoreV1Api;
import io.kubernetes.client.openapi.apis.VersionApi;
import io.kubernetes.client.openapi.models.V1APIGroup;
import io.kubernetes.client.openapi.models.V1APIResource;
import io.kubernetes.client.openapi.models.V1ConfigMap;
import io.kubernetes.client.openapi.models.V1ConfigMapList;
import io.kubernetes.client.openapi.models.V1Container;
import io.kubernetes.client.openapi.models.V1DeleteOptions;
import io.kubernetes.client.openapi.models.V1Namespace;
import io.kubernetes.client.openapi.models.V1ObjectMeta;
import io.kubernetes.client.openapi.models.V1Pod;
import io.kubernetes.client.openapi.models.V1PodSpec;
import io.kubernetes.client.openapi.models.V1Preconditions;
import io.kubernetes.client.openapi.models.V1SelfSubjectReview;
import io.kubernetes.client.openapi.models.VersionInfo;
import io.kubernetes.client.util.Config;
import io.kubernetes.client.util.PatchUtils;
import io.kubernetes.client.util.Watch;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSource;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.jar.JarEntry;
import java.util.jar.JarInputStream;
import java.util.jar.Manifest;
import okhttp3.Call;
import okhttp3.HttpUrl;
import okhttp3.Response;

/**
 * test-client-libs-polyglot driver: official Java client (io.kubernetes:client-java).
 *
 * <p>Runs the shared step list (run_polyglot.REQUIRED_STEPS) against --kubeconfig and writes an
 * rk-client-libs-polyglot-result/v1 JSON file to --result-out. Exit 0 when no step failed, 1 when a
 * step failed, 2 when the driver could not run.
 */
public final class Driver {
  static final String SCHEMA = "rk-client-libs-polyglot-result/v1";
  static final String LANG = "java";
  static final String MANAGER = "rk-polyglot-" + LANG;
  static final String RUN_LABEL = "polyglot.rustkube.dev/run-id";
  /** Per-run secret from the orchestrator (env, never argv): proves at cleanup that this run created the namespace. */
  static final String NONCE_LABEL = "polyglot.rustkube.dev/run-nonce";
  static final String NONCE_ENV = "RKPG_NAMESPACE_NONCE";
  static final String RBAC_SA = "rkpg-noperm";
  static final String NS_PREFIX = "rkpg-";
  static final int MAX_LIST_PAGES = 10;
  static final Set<Integer> PENDING_CODES = Set.of(405, 406, 415, 501);
  static final Set<String> ENDPOINT_404_STEPS = Set.of("openapi_v3", "pod_logs", "pod_exec", "rbac_forbidden");
  static final Gson GSON = new GsonBuilder().setPrettyPrinting().serializeNulls().create();

  static final class StepFailed extends Exception {
    StepFailed(String m) {
      super(m);
    }
  }

  static final class Skipped extends Exception {
    Skipped(String m) {
      super(m);
    }
  }

  @FunctionalInterface
  interface Step {
    Map<String, Object> run() throws Exception;
  }

  static void check(boolean cond, String msg) throws StepFailed {
    if (!cond) {
      throw new StepFailed(msg);
    }
  }

  static String now() {
    return Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();
  }

  static Map<String, Object> ev(Object... kv) {
    Map<String, Object> m = new LinkedHashMap<>();
    for (int i = 0; i + 1 < kv.length; i += 2) {
      m.put((String) kv[i], kv[i + 1]);
    }
    return m;
  }

  static int effectivePort(URI uri) {
    if (uri.getPort() > 0) {
      return uri.getPort();
    }
    return "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
  }

  /** Validate serverRelativeURL from /openapi/v3 is a single-slash same-origin path before sending credentials. */
  static URI validateServerRelativeUrl(String baseServer, String rel) throws StepFailed {
    check(rel != null && !rel.isEmpty(), "serverRelativeURL is empty");
    for (int i = 0; i < rel.length(); i++) {
      char ch = rel.charAt(i);
      check(ch > 0x20 && ch != 0x7f && ch != '\\', "serverRelativeURL contains illegal characters: " + rel);
    }
    check(rel.startsWith("/") && !rel.startsWith("//"), "serverRelativeURL must start with single '/': " + rel);
    String pathPart = rel.contains("?") ? rel.substring(0, rel.indexOf('?')) : rel;
    check(!pathPart.contains("://") && !rel.contains("#"), "serverRelativeURL must not set scheme or fragment: " + rel);
    final URI parsedRel;
    final URI base;
    try {
      parsedRel = new URI(rel);
      base = new URI(baseServer.replaceAll("/+$", ""));
    } catch (Exception e) {
      throw new StepFailed("invalid URL: " + e.getMessage());
    }
    check(parsedRel.getScheme() == null && parsedRel.getRawAuthority() == null
        && parsedRel.getHost() == null && parsedRel.getFragment() == null && parsedRel.getUserInfo() == null,
        "serverRelativeURL must be relative without scheme/authority: " + rel);
    check(("https".equalsIgnoreCase(base.getScheme()) || "http".equalsIgnoreCase(base.getScheme()))
        && base.getHost() != null, "invalid base server URL: " + baseServer);
    try {
      URI origin = new URI(base.getScheme(), null, base.getHost(), base.getPort(), "/", null, null);
      URI originResolved = origin.resolve(parsedRel);
      URI concatResolved = new URI(baseServer.replaceAll("/+$", "") + rel);
      for (URI resolved : List.of(originResolved, concatResolved)) {
        check(
            base.getScheme().equalsIgnoreCase(resolved.getScheme())
                && base.getHost().equalsIgnoreCase(resolved.getHost())
                && effectivePort(base) == effectivePort(resolved)
                && resolved.getUserInfo() == null
                && resolved.getFragment() == null,
            "serverRelativeURL " + rel + " resolved to different origin " + resolved);
      }
      return concatResolved;
    } catch (StepFailed sf) {
      throw sf;
    } catch (Exception e) {
      throw new StepFailed("serverRelativeURL resolution failed: " + e.getMessage());
    }
  }

  /** Read the actual loaded io.kubernetes client artifact version at runtime (never a compile-time property). */
  static String detectClientVersion() {
    List<String> pomPaths = List.of(
        "META-INF/maven/io.kubernetes/client-java/pom.properties",
        "META-INF/maven/io.kubernetes/client-java-api/pom.properties");
    for (Class<?> cls : List.of(Config.class, ApiClient.class)) {
      CodeSource cs = cls.getProtectionDomain() == null ? null : cls.getProtectionDomain().getCodeSource();
      URL loc = cs == null ? null : cs.getLocation();
      if (loc != null) {
        try (InputStream raw = loc.openStream(); JarInputStream jar = new JarInputStream(raw)) {
          Manifest mf = jar.getManifest();
          String manifestVer = null;
          if (mf != null) {
            manifestVer = mf.getMainAttributes().getValue("Implementation-Version");
            if (manifestVer == null || manifestVer.isBlank()) {
              manifestVer = mf.getMainAttributes().getValue("Bundle-Version");
            }
          }
          JarEntry entry;
          while ((entry = jar.getNextJarEntry()) != null) {
            if (pomPaths.contains(entry.getName())) {
              Properties props = new Properties();
              props.load(jar);
              String v = props.getProperty("version");
              if (v != null && !v.isBlank()) {
                return v.trim();
              }
            }
          }
          if (manifestVer != null && !manifestVer.isBlank()) {
            return manifestVer.trim();
          }
        } catch (Exception ignored) {
          // fall through to package metadata / classloader resource
        }
      }
      Package pkg = cls.getPackage();
      if (pkg != null) {
        String impl = pkg.getImplementationVersion();
        if (impl != null && !impl.isBlank()) {
          return impl.trim();
        }
      }
    }
    ClassLoader cl = ApiClient.class.getClassLoader();
    if (cl != null) {
      for (String p : pomPaths) {
        try (InputStream in = cl.getResourceAsStream(p)) {
          if (in != null) {
            Properties props = new Properties();
            props.load(in);
            String v = props.getProperty("version");
            if (v != null && !v.isBlank()) {
              return v.trim();
            }
          }
        } catch (Exception ignored) {
          // continue
        }
      }
    }
    return null;
  }

  /** Parse an API error body into a JSON map (empty map if non-JSON). */
  static Map<?, ?> parseErrorBody(ApiException ae) {
    try {
      Map<?, ?> body = GSON.fromJson(ae.getResponseBody(), Map.class);
      return body == null ? Map.of() : body;
    } catch (RuntimeException ignored) {
      return Map.of();
    }
  }

  /** (code, reason) of an API error; reason comes from the Status body. */
  static Object[] httpError(Throwable e) {
    if (e instanceof ApiException ae) {
      Map<?, ?> body = parseErrorBody(ae);
      String reason = body.get("reason") instanceof String r ? r : null;
      return new Object[] {ae.getCode(), reason};
    }
    return new Object[] {null, null};
  }

  final Map<String, String> args = new HashMap<>();
  boolean skipPodIo;
  ApiClient client;
  ApiClient longClient;
  CoreV1Api core;
  String ns;
  String runId;
  String expectedRbacUser;
  String logMarker;
  String execMarker;
  boolean nsCreated;
  String nsUid;
  String nsFailReason = "";

  String requireOwnedNamespace() throws StepFailed {
    if (!nsCreated || nsUid == null || nsUid.isEmpty()) {
      throw new StepFailed("aborted: namespace_create did not create namespace " + ns
          + " (" + (nsFailReason.isEmpty() ? "not created" : nsFailReason) + ")");
    }
    return nsUid;
  }

  V1ObjectMeta meta(String name, String... labels) {
    Map<String, String> l = new LinkedHashMap<>();
    l.put(RUN_LABEL, runId);
    for (int i = 0; i + 1 < labels.length; i += 2) {
      l.put(labels[i], labels[i + 1]);
    }
    return new V1ObjectMeta().name(name).labels(l);
  }

  V1ConfigMap patch(String name, String json, String format, boolean apply) throws ApiException {
    return PatchUtils.patch(
        V1ConfigMap.class,
        () -> {
          var req = core.patchNamespacedConfigMap(name, ns, new V1Patch(json));
          if (apply) {
            req = req.fieldManager(MANAGER).force(true);
          }
          return req.buildCall(null);
        },
        format,
        client);
  }

  Map<?, ?> rawGet(String path, List<Pair> query) throws Exception {
    validateServerRelativeUrl(client.getBasePath(), path);
    Map<String, String> headers = new HashMap<>();
    headers.put("Accept", "application/json");
    Call call =
        client.buildCall(
            client.getBasePath(), path, "GET", query, new ArrayList<>(), null, headers, new HashMap<>(),
            new HashMap<>(), new String[] {"BearerToken"}, null);
    URI base = new URI(client.getBasePath().replaceAll("/+$", ""));
    HttpUrl reqUrl = call.request().url();
    check(
        base.getScheme().equalsIgnoreCase(reqUrl.scheme())
            && base.getHost().equalsIgnoreCase(reqUrl.host())
            && effectivePort(base) == reqUrl.port(),
        "refusing cross-origin request URL " + reqUrl + " (expected " + client.getBasePath() + ")");
    try (Response r = call.execute()) {
      String body = r.body() == null ? "" : r.body().string();
      if (r.code() >= 400) {
        throw new ApiException(r.code(), r.headers().toMultimap(), body);
      }
      return GSON.fromJson(body, Map.class);
    }
  }

  /** First watch event for `name` strictly after `rv`: [type, object]. */
  Object[] watchFor(String rv, String sel, String name) throws Exception {
    try (Watch<V1ConfigMap> w =
        Watch.createWatch(
            longClient,
            new CoreV1Api(longClient)
                .listNamespacedConfigMap(ns)
                .labelSelector(sel)
                .resourceVersion(rv)
                .timeoutSeconds(20)
                .watch(true)
                .buildCall(null),
            new TypeToken<Watch.Response<V1ConfigMap>>() {}.getType())) {
      for (Watch.Response<V1ConfigMap> item : w) {
        if (item.object != null && item.object.getMetadata() != null && name.equals(item.object.getMetadata().getName())) {
          return new Object[] {item.type, item.object};
        }
      }
    }
    throw new StepFailed("watch from rv " + rv + " ended without an event for " + name);
  }

  Map<String, Object> version() throws Exception {
    VersionInfo v = new VersionApi(client).getCode().execute();
    return ev("gitCommit", v.getGitCommit(), "compiler", v.getCompiler(), "gitVersion", v.getGitVersion());
  }

  Map<String, Object> discovery() throws Exception {
    List<String> versions = new CoreApi(client).getAPIVersions().execute().getVersions();
    List<V1APIGroup> groups = new ApisApi(client).getAPIVersions().execute().getGroups();
    List<V1APIResource> res = core.getAPIResources().execute().getResources();
    List<V1APIResource> apps = new AppsV1Api(client).getAPIResources().execute().getResources();
    boolean coreV1 = versions != null && versions.contains("v1");
    boolean hasApps = groups != null && groups.stream().anyMatch(g -> "apps".equals(g.getName()));
    boolean hasCm = res != null && res.stream().anyMatch(r -> "configmaps".equals(r.getName()));
    boolean hasDeploy = apps != null && apps.stream().anyMatch(r -> "deployments".equals(r.getName()));
    check(coreV1 && hasApps && hasCm, "discovery incomplete");
    return ev("has_core_v1", coreV1, "has_apps", hasApps, "has_configmaps", hasCm, "has_deployments", hasDeploy,
        "group_count", groups == null ? 0 : groups.size());
  }

  Map<String, Object> openapi() throws Exception {
    Map<?, ?> index = rawGet("/openapi/v3", new ArrayList<>());
    Map<?, ?> paths = index == null ? Map.of() : (Map<?, ?>) index.get("paths");
    Map<?, ?> v1 = paths == null ? null : (Map<?, ?>) paths.get("api/v1");
    String rel = v1 == null ? null : (String) v1.get("serverRelativeURL");
    check(rel != null && !rel.isEmpty(), "openapi/v3 index has no api/v1 entry");
    validateServerRelativeUrl(client.getBasePath(), rel);
    String[] pq = rel.split("\\?", 2);
    List<Pair> query = new ArrayList<>();
    if (pq.length == 2) {
      for (String kv : pq[1].split("&")) {
        String[] p = kv.split("=", 2);
        query.add(new Pair(p[0], p.length == 2 ? java.net.URLDecoder.decode(p[1], StandardCharsets.UTF_8) : ""));
      }
    }
    Map<?, ?> doc = rawGet(pq[0], query);
    Map<?, ?> comps = doc == null ? null : (Map<?, ?>) doc.get("components");
    Map<?, ?> schemas = comps == null ? null : (Map<?, ?>) comps.get("schemas");
    Map<?, ?> cm = schemas == null ? null : (Map<?, ?>) schemas.get("io.k8s.api.core.v1.ConfigMap");
    Map<?, ?> props = cm == null ? null : (Map<?, ?>) cm.get("properties");
    boolean ok = props != null && props.containsKey("data");
    check(ok, "ConfigMap schema missing from /openapi/v3/api/v1");
    return ev("paths", paths.size(), "configmap_schema", ok);
  }

  Map<String, Object> nsCreate() throws Exception {
    String nonce = System.getenv(NONCE_ENV);
    check(nonce != null && !nonce.isEmpty(),
        NONCE_ENV + " is not set: refusing to create a namespace the orchestrator could not prove this run owns");
    ApiResponse<V1Namespace> resp = core.createNamespace(
        new V1Namespace().metadata(meta(ns, "polyglot.rustkube.dev/lang", LANG, NONCE_LABEL, nonce))).executeWithHttpInfo();
    int status = resp.getStatusCode();
    V1Namespace created = resp.getData();
    V1ObjectMeta md = created == null ? null : created.getMetadata();
    String uid = md == null ? null : md.getUid();
    Map<String, String> labels = md == null || md.getLabels() == null ? Map.of() : md.getLabels();
    // Positive creation evidence BEFORE any namespaced write: only 201 Created proves THIS POST created it (a 200 may
    // hand back an existing namespace), and the returned object must carry OUR run's nonce label.
    check(status == 201, "namespace create answered HTTP " + status + ", not 201 Created: refusing to adopt " + ns);
    check(md != null && ns.equals(md.getName()) && uid != null && !uid.trim().isEmpty(), "namespace create returned no uid");
    check(nonce.equals(labels.get(NONCE_LABEL)) && runId.equals(labels.get(RUN_LABEL)),
        "namespace " + ns + " returned by create does not carry this run's nonce label: refusing to adopt it");
    nsCreated = true;
    nsUid = uid;
    return ev("namespace", md.getName(), "uid", uid, "http_status", status, "nonce_label_verified", true);
  }

  Map<String, Object> crud() throws Exception {
    requireOwnedNamespace();
    V1ConfigMap created =
        core.createNamespacedConfigMap(ns, new V1ConfigMap().metadata(meta("crud", "polyglot.rustkube.dev/crud", "1")).data(Map.of("a", "1")))
            .execute();
    V1ConfigMap got = core.readNamespacedConfigMap("crud", ns).execute();
    check(Map.of("a", "1").equals(got.getData()), "read back data " + got.getData());
    got.setData(new HashMap<>(Map.of("a", "2")));
    V1ConfigMap updated = core.replaceNamespacedConfigMap("crud", ns, got).execute();
    check(Map.of("a", "2").equals(updated.getData()), "replace returned " + updated.getData());
    check(!Objects.equals(updated.getMetadata().getResourceVersion(), created.getMetadata().getResourceVersion()),
        "resourceVersion unchanged by update");
    V1ConfigMapList list = core.listNamespacedConfigMap(ns).labelSelector("polyglot.rustkube.dev/crud=1").execute();
    check(list.getItems().size() == 1 && "crud".equals(list.getItems().get(0).getMetadata().getName()), "label-selected list wrong");
    core.deleteNamespacedConfigMap("crud", ns).execute();
    Integer code = null;
    try {
      core.readNamespacedConfigMap("crud", ns).execute();
    } catch (ApiException e) {
      code = e.getCode();
    }
    check(Integer.valueOf(404).equals(code), "read after delete returned " + code);
    return ev("created_rv", created.getMetadata().getResourceVersion(), "updated_rv", updated.getMetadata().getResourceVersion(),
        "deleted", true);
  }

  Map<String, Object> notFound() throws Exception {
    requireOwnedNamespace();
    try {
      core.readNamespacedConfigMap("rkpg-does-not-exist", ns).execute();
    } catch (ApiException e) {
      Map<?, ?> body = parseErrorBody(e);
      Object apiVersion = body.get("apiVersion");
      Object kind = body.get("kind");
      Object statusField = body.get("status");
      Object reason = body.get("reason");
      Object codeObj = body.get("code");
      boolean codeIs404 = codeObj instanceof Number n && n.doubleValue() == 404.0 && n.intValue() == 404;
      check(
          e.getCode() == 404
              && "v1".equals(apiVersion)
              && "Status".equals(kind)
              && "Failure".equals(statusField)
              && "NotFound".equals(reason)
              && codeIs404,
          "expected full 404 NotFound Status, got http=" + e.getCode() + " body=" + body);
      return ev("status", e.getCode(), "apiVersion", apiVersion, "kind", kind,
          "status_field", statusField, "reason", reason, "code", 404);
    }
    throw new StepFailed("read of a missing configmap succeeded");
  }

  Map<String, Object> pagination() throws Exception {
    requireOwnedNamespace();
    for (int i = 0; i < 5; i++) {
      core.createNamespacedConfigMap(ns,
          new V1ConfigMap().metadata(meta("page-" + i, "polyglot.rustkube.dev/page", "1")).data(Map.of("i", String.valueOf(i))))
          .execute();
    }
    List<String> names = new ArrayList<>();
    int pages = 0;
    String token = null;
    while (pages < MAX_LIST_PAGES) {
      var req = core.listNamespacedConfigMap(ns).labelSelector("polyglot.rustkube.dev/page=1").limit(2);
      if (token != null) {
        req = req._continue(token);
      }
      V1ConfigMapList page = req.execute();
      pages++;
      check(page.getItems().size() <= 2, "page exceeds limit 2");
      page.getItems().forEach(cm -> names.add(cm.getMetadata().getName()));
      token = page.getMetadata() == null ? null : page.getMetadata().getContinue();
      if (token == null || token.isEmpty()) {
        break;
      }
    }
    check(token == null || token.isEmpty(), "pagination hit page cap (" + MAX_LIST_PAGES + ") with non-empty continue token");
    Collections.sort(names);
    check(names.equals(List.of("page-0", "page-1", "page-2", "page-3", "page-4")), "paginated names " + names);
    return ev("pages", pages, "items", names.size(), "terminated", true);
  }

  Map<String, Object> watchResume() throws Exception {
    requireOwnedNamespace();
    String sel = "polyglot.rustkube.dev/watch=1";
    String rv0 = core.listNamespacedConfigMap(ns).labelSelector(sel).execute().getMetadata().getResourceVersion();
    core.createNamespacedConfigMap(ns, new V1ConfigMap().metadata(meta("watched", "polyglot.rustkube.dev/watch", "1")).data(Map.of("v", "1")))
        .execute();
    Object[] first = watchFor(rv0, sel, "watched");
    String rv1 = ((V1ConfigMap) first[1]).getMetadata().getResourceVersion();
    check("ADDED".equals(first[0]) && rv1 != null, "first watch event " + first[0]);
    patch("watched", "{\"data\":{\"v\":\"2\"}}", V1Patch.PATCH_FORMAT_JSON_MERGE_PATCH, false);
    Object[] resumed = watchFor(rv1, sel, "watched");
    V1ConfigMap obj = (V1ConfigMap) resumed[1];
    check("MODIFIED".equals(resumed[0]) && obj.getData() != null && "2".equals(obj.getData().get("v")),
        "resumed watch from rv " + rv1 + " saw " + resumed[0]);
    return ev("list_rv", rv0, "first_event_type", first[0], "resume_from_rv", rv1, "resumed_event_type", resumed[0]);
  }

  Map<String, Object> patchMerge() throws Exception {
    requireOwnedNamespace();
    core.createNamespacedConfigMap(ns, new V1ConfigMap().metadata(meta("patched")).data(Map.of("a", "1", "b", "2"))).execute();
    V1ConfigMap out = patch("patched", "{\"data\":{\"b\":null,\"c\":\"3\"}}", V1Patch.PATCH_FORMAT_JSON_MERGE_PATCH, false);
    check(Map.of("a", "1", "c", "3").equals(out.getData()), "merge patch result " + out.getData());
    return ev("content_type", V1Patch.PATCH_FORMAT_JSON_MERGE_PATCH, "verified", true);
  }

  Map<String, Object> patchStrategic() throws Exception {
    requireOwnedNamespace();
    V1ConfigMap out = patch("patched", "{\"data\":{\"a\":null,\"d\":\"4\"},\"metadata\":{\"labels\":{\"smp\":\"yes\"}}}",
        V1Patch.PATCH_FORMAT_STRATEGIC_MERGE_PATCH, false);
    check(Map.of("c", "3", "d", "4").equals(out.getData()) && "yes".equals(out.getMetadata().getLabels().get("smp")),
        "strategic patch result " + out.getData());
    return ev("content_type", V1Patch.PATCH_FORMAT_STRATEGIC_MERGE_PATCH, "verified", true);
  }

  Map<String, Object> apply() throws Exception {
    requireOwnedNamespace();
    String body = "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"applied\",\"namespace\":\"" + ns
        + "\"},\"data\":{\"k\":\"%s\"}}";
    patch("applied", String.format(body, "v1"), V1Patch.PATCH_FORMAT_APPLY_YAML, true);
    V1ConfigMap out = patch("applied", String.format(body, "v2"), V1Patch.PATCH_FORMAT_APPLY_YAML, true);
    check(out.getData() != null && "v2".equals(out.getData().get("k")), "apply result " + out.getData());
    // client-java's model JSON drops metadata.managedFields on deserialization, so read them raw.
    Map<?, ?> raw = rawGet("/api/v1/namespaces/" + ns + "/configmaps/applied", new ArrayList<>());
    Map<?, ?> rawMeta = raw == null ? null : (Map<?, ?>) raw.get("metadata");
    List<?> mf = rawMeta == null || rawMeta.get("managedFields") == null ? List.of() : (List<?>) rawMeta.get("managedFields");
    Map<?, ?> mine = mf.stream().map(m -> (Map<?, ?>) m).filter(m -> MANAGER.equals(m.get("manager"))).findFirst().orElse(null);
    check(mine != null && "Apply".equals(mine.get("operation")), "managedFields lack an Apply entry for " + MANAGER + ": " + mf);
    return ev("content_type", V1Patch.PATCH_FORMAT_APPLY_YAML, "manager", MANAGER, "operation", mine.get("operation"));
  }

  Map<String, Object> rbac() throws Exception {
    requireOwnedNamespace();
    String path = args.getOrDefault("--restricted-kubeconfig", "");
    check(!path.isEmpty(), "orchestrator supplied no restricted kubeconfig");
    ApiClient restricted = Config.fromConfig(path);
    V1SelfSubjectReview ssr = new AuthenticationV1Api(restricted)
        .createSelfSubjectReview(new V1SelfSubjectReview().apiVersion("authentication.k8s.io/v1").kind("SelfSubjectReview"))
        .execute();
    String username = (ssr != null && ssr.getStatus() != null && ssr.getStatus().getUserInfo() != null)
        ? ssr.getStatus().getUserInfo().getUsername()
        : null;
    check(expectedRbacUser.equals(username) && !"system:anonymous".equals(username),
        "SelfSubjectReview returned user=" + username + ", expected " + expectedRbacUser);
    try {
      new CoreV1Api(restricted).listNamespacedSecret(ns).execute();
    } catch (ApiException e) {
      Map<?, ?> body = parseErrorBody(e);
      String reason = body.get("reason") instanceof String r ? r : null;
      String msg = body.get("message") instanceof String m ? m : "";
      boolean namesUser = msg.contains(expectedRbacUser) && !msg.contains("system:anonymous");
      check(e.getCode() == 403 && "Forbidden".equals(reason), "restricted list secrets returned " + e.getCode() + " " + reason);
      check(namesUser, "403 Forbidden message did not identify " + expectedRbacUser + ": " + msg);
      return ev("status", e.getCode(), "reason", reason, "authenticated", true,
          "username", username, "message_names_user", true);
    }
    throw new StepFailed("RBAC not enforced: restricted identity listed secrets");
  }

  Map<String, Object> podLogs() throws Exception {
    if (skipPodIo) {
      throw new Skipped("--skip-pod-io");
    }
    requireOwnedNamespace();
    // client-java 28 initialises `overhead` to `{}`; a non-null map is sent and
    // rejected ("Pod Overhead set without corresponding RuntimeClass").
    V1Pod pod = new V1Pod().metadata(meta("io")).spec(new V1PodSpec().overhead(null).restartPolicy("Never").terminationGracePeriodSeconds(0L)
        .containers(List.of(new V1Container().name("c").image(args.get("--pod-image"))
            .command(List.of("sh", "-c", "echo " + logMarker + "; exec sleep 3600")))));
    core.createNamespacedPod(ns, pod).execute();
    long deadline = System.nanoTime() + (long) (Double.parseDouble(args.getOrDefault("--pod-timeout", "180")) * 1e9);
    String phase = null;
    while (System.nanoTime() < deadline) {
      V1Pod p = core.readNamespacedPod("io", ns).execute();
      phase = p.getStatus() == null ? null : p.getStatus().getPhase();
      if ("Running".equals(phase)) {
        break;
      }
      Thread.sleep(1000);
    }
    check("Running".equals(phase), "pod phase " + phase);
    String text = "";
    for (int i = 0; i < 30; i++) {
      text = core.readNamespacedPodLog("io", ns).container("c").execute();
      if (text != null && text.contains(logMarker)) {
        return ev("marker_found", true);
      }
      Thread.sleep(1000);
    }
    throw new StepFailed("log marker missing; got " + text);
  }

  Map<String, Object> podExec() throws Exception {
    if (skipPodIo) {
      throw new Skipped("--skip-pod-io");
    }
    requireOwnedNamespace();
    Process proc = new Exec(longClient).exec(ns, "io", new String[] {"sh", "-c", "echo " + execMarker}, "c", false, false);
    ByteArrayOutputStream stdoutBuf = new ByteArrayOutputStream();
    ByteArrayOutputStream stderrBuf = new ByteArrayOutputStream();
    Thread stdoutReader = new Thread(() -> {
      try (InputStream in = proc.getInputStream()) {
        in.transferTo(stdoutBuf);
      } catch (Exception ignored) {
        // stream closed by websocket teardown
      }
    });
    Thread stderrReader = new Thread(() -> {
      try (InputStream err = proc.getErrorStream()) {
        err.transferTo(stderrBuf);
      } catch (Exception ignored) {
        // stream closed by websocket teardown
      }
    });
    stdoutReader.start();
    stderrReader.start();
    boolean exited = proc.waitFor(60, TimeUnit.SECONDS);
    if (!exited) {
      proc.destroyForcibly();
      stdoutReader.join(2000);
      stderrReader.join(2000);
      throw new StepFailed("exec timed out waiting for process exit");
    }
    stdoutReader.join(5000);
    stderrReader.join(5000);
    int exitCode = proc.exitValue();
    proc.destroy();
    String stdoutText = stdoutBuf.toString(StandardCharsets.UTF_8);
    String stderrText = stderrBuf.toString(StandardCharsets.UTF_8);
    check(exitCode == 0, "exec exited with code " + exitCode + " (stdout=" + stdoutText + ", stderr=" + stderrText + ")");
    check(stdoutText.contains(execMarker), "exec marker missing from stdout (stdout=" + stdoutText + ", stderr=" + stderrText + ")");
    return ev("marker_found", true, "exit_code", exitCode);
  }

  Map<String, Object> nsDelete() throws Exception {
    String uid = requireOwnedNamespace();
    V1Namespace live = core.readNamespace(ns).execute();
    String liveUid = live.getMetadata() == null ? null : live.getMetadata().getUid();
    Map<String, String> liveLabels = live.getMetadata() == null || live.getMetadata().getLabels() == null
        ? Map.of() : live.getMetadata().getLabels();
    check(uid.equals(liveUid), "refusing to delete namespace " + ns + ": live uid " + liveUid + " != created uid " + uid);
    check(runId.equals(liveLabels.get(RUN_LABEL)),
        "refusing to delete namespace " + ns + ": run label " + liveLabels.get(RUN_LABEL) + " != " + runId);
    V1DeleteOptions delOpts = new V1DeleteOptions()
        .apiVersion("v1")
        .kind("DeleteOptions")
        .preconditions(new V1Preconditions().uid(uid));
    // Raw call: the API returns the Namespace (status object) where the generated return type is V1Status.
    try (Response r = core.deleteNamespace(ns).body(delOpts).buildCall(null).execute()) {
      check(r.code() == 200 || r.code() == 202, "delete namespace HTTP " + r.code());
      return ev("namespace", ns, "uid", uid, "accepted", true, "http_status", r.code());
    }
  }

  int run(String[] argv) throws Exception {
    for (int i = 0; i < argv.length; i++) {
      if ("--skip-pod-io".equals(argv[i])) {
        skipPodIo = true;
      } else if (argv[i].startsWith("--") && i + 1 < argv.length) {
        args.put(argv[i], argv[++i]);
      } else {
        throw new IllegalArgumentException("bad argument " + argv[i]);
      }
    }
    for (String k : List.of("--kubeconfig", "--namespace", "--run-id", "--result-out", "--pod-image")) {
      if (!args.containsKey(k)) {
        throw new IllegalArgumentException("missing " + k);
      }
    }
    ns = args.get("--namespace");
    runId = args.get("--run-id");
    expectedRbacUser = "system:serviceaccount:" + NS_PREFIX + "rbac-" + runId + ":" + RBAC_SA;
    logMarker = "rk-polyglot-log-" + LANG + "-" + runId;
    execMarker = "rk-polyglot-exec-" + LANG + "-" + runId;
    Map<String, Object> result = new LinkedHashMap<>();
    result.put("schema", SCHEMA);
    result.put("lang", LANG);
    result.put("client_library", "io.kubernetes:client-java");
    result.put("client_version", detectClientVersion());
    result.put("runtime", "java " + System.getProperty("java.version"));
    result.put("namespace", ns);
    result.put("run_id", runId);
    result.put("started_at", now());
    List<Map<String, Object>> steps = new ArrayList<>();
    result.put("steps", steps);

    client = Config.fromConfig(args.get("--kubeconfig"));
    longClient = Config.fromConfig(args.get("--kubeconfig"));
    longClient.setHttpClient(longClient.getHttpClient().newBuilder().readTimeout(0, TimeUnit.SECONDS).build());
    core = new CoreV1Api(client);

    Map<String, Step> plan = new LinkedHashMap<>();
    plan.put("version", this::version);
    plan.put("discovery", this::discovery);
    plan.put("openapi_v3", this::openapi);
    plan.put("namespace_create", this::nsCreate);
    plan.put("configmap_crud", this::crud);
    plan.put("not_found_status", this::notFound);
    plan.put("list_pagination", this::pagination);
    plan.put("watch_resume", this::watchResume);
    plan.put("patch_merge", this::patchMerge);
    plan.put("patch_strategic", this::patchStrategic);
    plan.put("patch_apply", this::apply);
    plan.put("rbac_forbidden", this::rbac);
    plan.put("pod_logs", this::podLogs);
    plan.put("pod_exec", this::podExec);
    plan.put("namespace_delete", this::nsDelete);

    boolean failed = false;
    for (Map.Entry<String, Step> e : plan.entrySet()) {
      long t0 = System.nanoTime();
      Map<String, Object> rec = new LinkedHashMap<>();
      rec.put("name", e.getKey());
      rec.put("status", "pass");
      rec.put("detail", "");
      try {
        Map<String, Object> evidence = e.getValue().run();
        rec.put("evidence", evidence == null ? Map.of() : evidence);
      } catch (Skipped s) {
        rec.put("status", "skipped");
        rec.put("detail", s.getMessage());
        rec.put("evidence", Map.of());
      } catch (Exception ex) {
        Object[] cr = httpError(ex);
        Integer code = (Integer) cr[0];
        boolean pending = code != null && (PENDING_CODES.contains(code)
            || (code == 404 && ENDPOINT_404_STEPS.contains(e.getKey()) && !"NotFound".equals(cr[1])));
        rec.put("status", pending ? "pending" : "fail");
        String msg = ex instanceof StepFailed ? ex.getMessage() : ex.getClass().getSimpleName() + ": " + ex.getMessage();
        rec.put("detail", msg == null ? "" : msg.substring(0, Math.min(800, msg.length())));
        rec.put("evidence", ev("http_status", code, "reason", cr[1]));
        failed |= !pending;
        if ("namespace_create".equals(e.getKey())) {
          nsFailReason = code != null ? ("HTTP " + code + " " + cr[1]) : (msg == null ? "" : msg);
        }
      }
      rec.put("elapsed_ms", (System.nanoTime() - t0) / 1_000_000);
      steps.add(rec);
    }
    result.put("finished_at", now());
    Files.writeString(Path.of(args.get("--result-out")), GSON.toJson(result) + "\n");
    return failed ? 1 : 0;
  }

  public static void main(String[] argv) {
    int rc;
    try {
      rc = new Driver().run(argv);
    } catch (Exception e) {
      e.printStackTrace();
      rc = 2;
    }
    System.exit(rc);
  }
}
