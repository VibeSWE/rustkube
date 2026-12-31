//! Cobra-compatible `__complete` / `__completeNoDesc` and shell completion generators.
//!
//! Static completion candidates (commands, flags, subcommands, and built-in resources) are
//! emitted without heap allocation on steady-state paths so `kctl __complete` stays under 3 ms.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::sync::OnceLock;

use kctl_discovery::{ApiResource, RestMapper, cache_path_for_server, load_cache};
use kctl_kubeconfig::{KubeConfig, Overrides, load_with_explicit, resolve_context};

use crate::{CompleteRequest, KctlError, err_cold};

/// Shell supported by the `completion` command.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum CompletionShell {
    /// Bourne Again SHell.
    Bash,
    /// Z shell.
    Zsh,
    /// Friendly Interactive SHell.
    Fish,
    /// PowerShell.
    PowerShell,
}

impl CompletionShell {
    /// Parses a shell name (`bash`, `zsh`, `fish`, or `powershell`).
    ///
    /// # Errors
    /// Returns a usage error for unknown shells.
    pub fn parse(raw: &str) -> Result<Self, KctlError> {
        if raw.eq_ignore_ascii_case("bash") {
            Ok(Self::Bash)
        } else if raw.eq_ignore_ascii_case("zsh") {
            Ok(Self::Zsh)
        } else if raw.eq_ignore_ascii_case("fish") {
            Ok(Self::Fish)
        } else if raw.eq_ignore_ascii_case("powershell") {
            Ok(Self::PowerShell)
        } else {
            Err(err_cold(
                2,
                format!("unsupported shell `{raw}`; expected bash, zsh, fish, or powershell"),
            ))
        }
    }

    /// Canonical lowercase shell name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bash => "bash",
            Self::Zsh => "zsh",
            Self::Fish => "fish",
            Self::PowerShell => "powershell",
        }
    }
}

/// Directive code for `ShellCompDirectiveNoFileComp`.
pub const DIRECTIVE_NO_FILE_COMP: u8 = 4;
/// Directive code for `ShellCompDirectiveDefault`.
pub const DIRECTIVE_DEFAULT: u8 = 0;

type Candidate = (&'static str, &'static str);

const COMMANDS: &[Candidate] = &[
    (
        "api-resources",
        "Print the supported API resources on the server",
    ),
    (
        "api-versions",
        "Print the supported API versions on the server",
    ),
    ("annotate", "Update the annotations on a resource"),
    (
        "apply",
        "Apply a configuration to a resource by file name or stdin",
    ),
    ("attach", "Attach to a running container"),
    ("auth", "Inspect authorization"),
    (
        "autoscale",
        "Auto-scale a Deployment, ReplicaSet, StatefulSet, or ReplicationController",
    ),
    ("certificate", "Modify certificate signing requests"),
    ("cluster-info", "Display cluster information"),
    (
        "completion",
        "Output shell completion code for bash, zsh, fish, or powershell",
    ),
    ("config", "Modify kubeconfig files"),
    ("cordon", "Mark node as unschedulable"),
    ("cp", "Copy files between local filesystem and pods"),
    ("create", "Create a resource from a file or from stdin"),
    ("debug", "Create debugging sessions for workloads and nodes"),
    (
        "delete",
        "Delete resources by file names, resources and names, or by selectors",
    ),
    (
        "describe",
        "Show details of a specific resource or group of resources",
    ),
    (
        "diff",
        "Diff the live version against a would-be applied version",
    ),
    ("drain", "Drain node in preparation for maintenance"),
    ("edit", "Edit a resource on the server"),
    ("events", "List events for the cluster"),
    ("exec", "Execute a command in a container"),
    (
        "explain",
        "Documentation of resources, fields, and field paths",
    ),
    ("expose", "Expose a resource as a new Kubernetes service"),
    ("get", "Display one or many resources"),
    ("help", "Help about any command"),
    ("kustomize", "Build a kustomization target from a directory"),
    ("label", "Update the labels on a resource"),
    ("logs", "Print the logs for a container in a pod"),
    ("patch", "Update fields of a resource"),
    ("plugin", "Provides utilities for interacting with plugins"),
    ("port-forward", "Forward one or more local ports to a pod"),
    ("proxy", "Run a proxy to the Kubernetes API server"),
    ("replace", "Replace a resource by file name or stdin"),
    ("rollout", "Manage the rollout of a resource"),
    ("run", "Run a particular image on the cluster"),
    ("scale", "Set a new size for a resource"),
    ("set", "Set specific features on objects"),
    ("taint", "Update the taints on one or more nodes"),
    ("top", "Display resource usage (CPU/Memory/Storage)"),
    ("uncordon", "Mark node as schedulable"),
    ("version", "Print the client and server version information"),
    (
        "wait",
        "Wait for a specific condition on one or many resources",
    ),
];

const ROLLOUT_SUBCOMMANDS: &[Candidate] = &[
    ("status", "Show the status of the rollout"),
    ("restart", "Restart a resource"),
    ("pause", "Mark the provided resource as paused"),
    ("resume", "Resume a paused resource"),
    ("history", "View rollout history"),
    ("undo", "Undo a previous rollout"),
];

const SET_SUBCOMMANDS: &[Candidate] = &[
    ("image", "Update the image of a pod template"),
    ("env", "Update environment variables on a pod template"),
    (
        "resources",
        "Update resource requests/limits on objects with pod templates",
    ),
    ("selector", "Set the selector on a resource"),
    ("serviceaccount", "Update the service account of a resource"),
    ("subject", "Update the subjects of a role binding"),
];

const TOP_SUBCOMMANDS: &[Candidate] = &[
    ("nodes", "Display resource usage of nodes"),
    ("pods", "Display resource usage of pods"),
];

const AUTH_SUBCOMMANDS: &[Candidate] = &[
    ("can-i", "Check whether an action is allowed"),
    (
        "reconcile",
        "Reconciles rules for RBAC role, role binding, cluster role, and cluster role binding objects",
    ),
    ("whoami", "Experimental: Check self subject attributes"),
];

const CERTIFICATE_SUBCOMMANDS: &[Candidate] = &[
    ("approve", "Approve a certificate signing request"),
    ("deny", "Deny a certificate signing request"),
];

const CONFIG_SUBCOMMANDS: &[Candidate] = &[
    ("current-context", "Display the current-context"),
    (
        "delete-cluster",
        "Delete the specified cluster from the kubeconfig",
    ),
    (
        "delete-context",
        "Delete the specified context from the kubeconfig",
    ),
    (
        "delete-user",
        "Delete the specified user from the kubeconfig",
    ),
    ("get-contexts", "Describe one or many contexts"),
    (
        "rename-context",
        "Renames a context from the kubeconfig file",
    ),
    ("set", "Set an individual value in a kubeconfig file"),
    ("set-cluster", "Set a cluster entry in kubeconfig"),
    ("set-context", "Set a context entry in kubeconfig"),
    ("set-credentials", "Set a user entry in kubeconfig"),
    ("unset", "Unset an individual value in a kubeconfig file"),
    (
        "use-context",
        "Set the current-context in a kubeconfig file",
    ),
    ("view", "Display merged kubeconfig settings"),
];

const CREATE_SUBCOMMANDS: &[Candidate] = &[
    ("clusterrole", "Create a cluster role"),
    (
        "clusterrolebinding",
        "Create a cluster role binding for a particular cluster role",
    ),
    (
        "configmap",
        "Create a config map from a local file, directory or literal value",
    ),
    ("cronjob", "Create a cron job with the specified name"),
    ("deploy", "Create a deployment with the specified name"),
    ("deployment", "Create a deployment with the specified name"),
    ("ing", "Create an ingress with the specified name"),
    ("ingress", "Create an ingress with the specified name"),
    ("job", "Create a job with the specified name"),
    ("namespace", "Create a namespace with the specified name"),
    ("role", "Create a role with single rule"),
    (
        "rolebinding",
        "Create a role binding for a particular role or cluster role",
    ),
    ("sa", "Create a service account with the specified name"),
    ("secret", "Create a secret using a specified subcommand"),
    ("service", "Create a service using a specified subcommand"),
    (
        "serviceaccount",
        "Create a service account with the specified name",
    ),
    ("svc", "Create a service using a specified subcommand"),
    ("cj", "Create a cron job with the specified name"),
];

const COMPLETION_SUBCOMMANDS: &[Candidate] = &[
    ("bash", "Generate bash completion script"),
    ("fish", "Generate fish completion script"),
    ("powershell", "Generate powershell completion script"),
    ("zsh", "Generate zsh completion script"),
];

const PLUGIN_SUBCOMMANDS: &[Candidate] = &[(
    "list",
    "List all visible plugin executables on a user's PATH",
)];

const GENERIC_SECRET_SUBCOMMAND: &[Candidate] = &[(
    "generic",
    "Create a secret from a local file, directory, or literal value",
)];

const GLOBAL_FLAGS: &[Candidate] = &[
    (
        "--kubeconfig",
        "Path to the kubeconfig file to use for CLI requests.",
    ),
    ("--context", "The name of the kubeconfig context to use"),
    ("-n", "If present, the namespace scope for this CLI request"),
    (
        "--namespace",
        "If present, the namespace scope for this CLI request",
    ),
    (
        "-A",
        "If present, list the requested object(s) across all namespaces",
    ),
    (
        "--all-namespaces",
        "If present, list the requested object(s) across all namespaces",
    ),
    ("-s", "The address and port of the Kubernetes API server"),
    (
        "--server",
        "The address and port of the Kubernetes API server",
    ),
    (
        "--token",
        "Bearer token for authentication to the API server",
    ),
    (
        "--insecure-skip-tls-verify",
        "If true, the server's certificate will not be checked for validity",
    ),
    (
        "--request-timeout",
        "The length of time to wait before giving up on a single server request",
    ),
    ("--cache-dir", "Default cache directory"),
    ("-h", "Help for the current command"),
    ("--help", "Help for the current command"),
];

const GET_FLAGS: &[Candidate] = &[
    (
        "-o",
        "Output format. One of: json|yaml|name|wide|jsonpath=|go-template=|custom-columns=",
    ),
    (
        "--output",
        "Output format. One of: json|yaml|name|wide|jsonpath=|go-template=|custom-columns=",
    ),
    (
        "-w",
        "Watch the resource(s) until the desired condition is met",
    ),
    (
        "--watch",
        "Watch the resource(s) until the desired condition is met",
    ),
    (
        "--watch-only",
        "Watch for changes to the requested object(s), without listing/getting first",
    ),
    (
        "--output-watch-events",
        "Output watch event objects when --watch or --watch-only is used",
    ),
    ("-l", "Label selector to filter on"),
    ("--selector", "Label selector to filter on"),
    ("--field-selector", "Selector (field query) to filter on"),
    (
        "--sort-by",
        "If non-empty, sort list types using this field specification",
    ),
    (
        "--subresource",
        "If specified, the requested subresource will be retrieved",
    ),
    (
        "--no-headers",
        "When using the default or custom-column output format, don't print headers",
    ),
    (
        "--show-labels",
        "When printing, show all labels as the last column",
    ),
    (
        "-L",
        "Accepts a comma separated list of labels that are going to be presented as columns",
    ),
    (
        "--label-columns",
        "Accepts a comma separated list of labels that are going to be presented as columns",
    ),
    (
        "--show-kind",
        "If present, list the resource type for the requested object(s)",
    ),
    (
        "--chunk-size",
        "Return large lists in chunks rather than all at once",
    ),
    (
        "--allow-missing-template-keys",
        "If true, ignore any errors in templates when a field or map key is missing",
    ),
];

const APPLY_FLAGS: &[Candidate] = &[
    ("-f", "The files that contain the configurations to apply"),
    (
        "--filename",
        "The files that contain the configurations to apply",
    ),
    ("-k", "Process a kustomization directory"),
    ("--kustomize", "Process a kustomization directory"),
    (
        "-R",
        "Process the directory used in -f, --filename recursively",
    ),
    (
        "--recursive",
        "Process the directory used in -f, --filename recursively",
    ),
    (
        "--server-side",
        "If true, apply runs in the server instead of the client",
    ),
    (
        "--force-conflicts",
        "If true, server-side apply will force the changes against conflicts",
    ),
    (
        "--field-manager",
        "Name of the manager used to track field ownership",
    ),
    ("--dry-run", "Must be none, client, or server"),
    (
        "--prune",
        "Delete objects that are not in the current set of configuration files",
    ),
    (
        "--prune-allowlist",
        "Overwrite the default allowlist with <group/version/kind> for --prune",
    ),
    (
        "--all",
        "Select all resources in the namespace of the specified resource types",
    ),
    ("-l", "Selector (label query) to filter on"),
    ("--selector", "Selector (label query) to filter on"),
    (
        "--load-restrictor",
        "Load restrictions for kustomize directories",
    ),
    ("-o", "Output format"),
    ("--output", "Output format"),
];

const DELETE_FLAGS: &[Candidate] = &[
    ("-f", "The files that contain the configurations to delete"),
    (
        "--filename",
        "The files that contain the configurations to delete",
    ),
    ("-k", "Process a kustomization directory"),
    ("--kustomize", "Process a kustomization directory"),
    (
        "-R",
        "Process the directory used in -f, --filename recursively",
    ),
    (
        "--recursive",
        "Process the directory used in -f, --filename recursively",
    ),
    ("-l", "Selector (label query) to filter on"),
    ("--selector", "Selector (label query) to filter on"),
    (
        "--all",
        "Delete all resources, in the namespace of the specified resource types",
    ),
    (
        "--ignore-not-found",
        "Treat not found as a successful delete",
    ),
    (
        "--grace-period",
        "Period of time in seconds given to the resource to terminate gracefully",
    ),
    (
        "--force",
        "If true, immediately remove resources from API and bypass graceful deletion",
    ),
    ("--cascade", "Must be background, foreground, or orphan"),
    ("--dry-run", "Must be none, client, or server"),
    (
        "--load-restrictor",
        "Load restrictions for kustomize directories",
    ),
    ("-o", "Output format"),
    ("--output", "Output format"),
];

const PATCH_FLAGS: &[Candidate] = &[
    ("--type", "Type of patch to use: strategic, merge, or json"),
    ("-p", "The patch to be applied to the resource JSON file"),
    (
        "--patch",
        "The patch to be applied to the resource JSON file",
    ),
    (
        "--patch-file",
        "A file containing a patch to be applied to the resource",
    ),
    ("--subresource", "Subresource to patch"),
    ("--dry-run", "Must be none, client, or server"),
    ("-o", "Output format"),
    ("--output", "Output format"),
];

const CREATE_FLAGS: &[Candidate] = &[
    (
        "-f",
        "Filename, directory, or URL to files to use to create the resource",
    ),
    (
        "--filename",
        "Filename, directory, or URL to files to use to create the resource",
    ),
    (
        "-R",
        "Process the directory used in -f, --filename recursively",
    ),
    (
        "--recursive",
        "Process the directory used in -f, --filename recursively",
    ),
    (
        "--from-literal",
        "Key and literal value to insert in generated configmap/secret",
    ),
    (
        "--from-file",
        "Key file can be specified using its file path or key=path",
    ),
    (
        "--from-env-file",
        "Specify the path to a file to read lines of key=val",
    ),
    ("--type", "The type of secret to create"),
    ("--image", "Image name to run"),
    ("--replicas", "Number of replicas to create"),
    ("--port", "The port that this container exposes"),
    ("--tcp", "Port mappings to expose on the service"),
    (
        "--clusterip",
        "Assign your own ClusterIP or set to None for a headless service",
    ),
    (
        "--node-port",
        "Port used to expose the service on each node",
    ),
    ("--external-name", "External name of the service"),
    ("--from", "The name of the resource to create from"),
    ("--schedule", "Cronjob schedule in cron format"),
    ("--restart", "Policy for restarting pods of the cronjob"),
    ("--class", "Ingress class name to use"),
    ("--rule", "Ingress rule in host/path=service:port form"),
    ("--default-backend", "Default backend for the ingress"),
    ("--verb", "Allowed verbs for the role"),
    ("--resource", "Resources the role applies to"),
    ("--resource-name", "Resource names the rule applies to"),
    ("--role", "Role to bind"),
    ("--clusterrole", "ClusterRole to bind"),
    ("--serviceaccount", "Service account subject to bind"),
    ("--user", "User subject to bind"),
    ("--group", "Group subject to bind"),
    ("--dry-run", "Must be none, client, or server"),
    ("-o", "Output format"),
    ("--output", "Output format"),
];

const REPLACE_FLAGS: &[Candidate] = &[
    ("-f", "The files that contain the configurations to replace"),
    (
        "--filename",
        "The files that contain the configurations to replace",
    ),
    (
        "-R",
        "Process the directory used in -f, --filename recursively",
    ),
    (
        "--recursive",
        "Process the directory used in -f, --filename recursively",
    ),
    ("--force", "Delete and re-create the specified resource"),
    ("--subresource", "Subresource to replace"),
    ("--dry-run", "Must be none, client, or server"),
    ("-o", "Output format"),
    ("--output", "Output format"),
];

const DIFF_FLAGS: &[Candidate] = &[
    ("-f", "The files that contain the configurations to diff"),
    (
        "--filename",
        "The files that contain the configurations to diff",
    ),
    ("-k", "Process a kustomization directory"),
    ("--kustomize", "Process a kustomization directory"),
    (
        "-R",
        "Process the directory used in -f, --filename recursively",
    ),
    (
        "--recursive",
        "Process the directory used in -f, --filename recursively",
    ),
    (
        "--server-side",
        "If true, apply runs in the server instead of the client",
    ),
    (
        "--field-manager",
        "Name of the manager used to track field ownership",
    ),
    (
        "--load-restrictor",
        "Load restrictions for kustomize directories",
    ),
];

const WAIT_FLAGS: &[Candidate] = &[
    (
        "--for",
        "The condition to wait on: condition=, delete, or jsonpath=",
    ),
    ("--timeout", "The length of time to wait before giving up"),
    ("-l", "Selector (label query) to filter on"),
    ("--selector", "Selector (label query) to filter on"),
    (
        "--all",
        "Select all resources in the namespace of the specified resource types",
    ),
];

const META_FLAGS: &[Candidate] = &[
    (
        "--overwrite",
        "If true, allow labels/annotations to be overwritten",
    ),
    ("--dry-run", "Must be none, client, or server"),
    ("-o", "Output format"),
    ("--output", "Output format"),
];

const CONFIG_FLAGS: &[Candidate] = &[
    (
        "--minify",
        "Remove all information not used by current-context from the output",
    ),
    ("--raw", "Display raw byte data and secrets"),
    ("--cluster", "The name of the kubeconfig cluster to use"),
    ("--user", "The name of the kubeconfig user to use"),
    (
        "--certificate-authority",
        "Path to a certificate authority file",
    ),
    ("--username", "Username to use for basic authentication"),
    ("--password", "Password to use for basic authentication"),
    ("--client-certificate", "Path to a client certificate file"),
    ("--client-key", "Path to a client key file"),
    ("--current", "Modify the current context"),
];

const API_RESOURCES_FLAGS: &[Candidate] = &[
    ("--namespaced", "If true, display only namespaced resources"),
    (
        "--api-group",
        "Limit to resources in the specified API group",
    ),
    (
        "--verbs",
        "Limit to resources that support the specified verbs",
    ),
    (
        "--categories",
        "Limit to resources that belong to the specified categories",
    ),
    (
        "--sort-by",
        "If non-empty, sort list of resources using specified field (name or kind)",
    ),
    ("--cached", "Use the cached list of resources if available"),
    (
        "--no-headers",
        "When using the default output format, don't print headers",
    ),
    ("-o", "Output format: name, table, or wide"),
    ("--output", "Output format: name, table, or wide"),
];

const VERSION_FLAGS: &[Candidate] = &[
    ("--client", "If true, show only the client version"),
    ("-o", "Output format: json or yaml"),
    ("--output", "Output format: json or yaml"),
];

const KUSTOMIZE_FLAGS: &[Candidate] = &[(
    "--load-restrictor",
    "Load restrictions: LoadRestrictionsRootOnly or LoadRestrictionsNone",
)];

const PLUGIN_FLAGS: &[Candidate] = &[(
    "--name-only",
    "If true, display only the binary name of each plugin, rather than its full path",
)];

const DESCRIBE_FLAGS: &[Candidate] = &[
    (
        "-A",
        "If present, list the requested object(s) across all namespaces",
    ),
    (
        "--all-namespaces",
        "If present, list the requested object(s) across all namespaces",
    ),
    ("-l", "Selector (label query) to filter on"),
    ("--selector", "Selector (label query) to filter on"),
];

const EXPLAIN_FLAGS: &[Candidate] = &[
    (
        "--api-version",
        "Get the documentation for a specific API version",
    ),
    ("-R", "Print the fields of fields recursively"),
    ("--recursive", "Print the fields of fields recursively"),
];

const ROLLOUT_FLAGS: &[Candidate] = &[
    ("--timeout", "The length of time to wait before giving up"),
    ("--to-revision", "The revision to rollback to"),
    ("--revision", "The revision to view"),
];

const SCALE_FLAGS: &[Candidate] = &[
    ("--replicas", "The new desired number of replicas"),
    ("--current-replicas", "Precondition for current size"),
    ("--resource-version", "Precondition for resource version"),
];

const AUTOSCALE_FLAGS: &[Candidate] = &[
    ("--min", "The lower limit for the number of replicas"),
    ("--max", "The upper limit for the number of replicas"),
    (
        "--cpu-percent",
        "The target average CPU utilization percentage",
    ),
    (
        "--name",
        "The name for the generated HorizontalPodAutoscaler",
    ),
];

const SET_FLAGS: &[Candidate] = &[
    (
        "-c",
        "The names of containers in the selected pod templates to change",
    ),
    (
        "--containers",
        "The names of containers in the selected pod templates to change",
    ),
    (
        "--limits",
        "The resource requirement limits for this container",
    ),
    (
        "--requests",
        "The resource requirement requests for this container",
    ),
    ("--subjects", "The subjects of the role binding"),
];

const EXPOSE_FLAGS: &[Candidate] = &[
    ("--port", "The port exposed on the service"),
    (
        "--target-port",
        "Name or number for the port on the container",
    ),
    ("--name", "The name of the exposed service"),
    ("--protocol", "The IP protocol for the exposed service"),
    (
        "--type",
        "Type for this service: ClusterIP, NodePort, or LoadBalancer",
    ),
];

const RUN_FLAGS: &[Candidate] = &[
    ("--image", "The image for the container to run"),
    ("--port", "The port that this container exposes"),
    ("-e", "Environment variables to set in the container"),
    ("--env", "Environment variables to set in the container"),
    ("--restart", "The restart policy for this Pod"),
    ("--dry-run", "Must be none, client, or server"),
];

const TOP_FLAGS: &[Candidate] = &[
    (
        "--containers",
        "If present, print usage of containers within a pod",
    ),
    (
        "--sort-by",
        "If non-empty, sort pods list using specified field",
    ),
    (
        "-A",
        "If present, list the requested object(s) across all namespaces",
    ),
    (
        "--all-namespaces",
        "If present, list the requested object(s) across all namespaces",
    ),
    ("--sum", "Print the sum of the resource usage"),
    (
        "--no-headers",
        "When using the default output format, don't print headers",
    ),
];

const EVENTS_FLAGS: &[Candidate] = &[
    (
        "--for",
        "Filter events to only those pertaining to the specified resource",
    ),
    ("--types", "Output only events of these types"),
    (
        "--sort-by",
        "If non-empty, sort list types using this field specification",
    ),
    (
        "-A",
        "If present, list the requested object(s) across all namespaces",
    ),
    (
        "--all-namespaces",
        "If present, list the requested object(s) across all namespaces",
    ),
    ("-w", "Watch the events as they are emitted"),
    ("--watch", "Watch the events as they are emitted"),
];

const AUTH_FLAGS: &[Candidate] = &[
    ("--as", "Username to impersonate for the operation"),
    (
        "--list",
        "If true, list all rules via SelfSubjectRulesReview",
    ),
    ("-f", "Files that contain the configurations to reconcile"),
    (
        "--filename",
        "Files that contain the configurations to reconcile",
    ),
    (
        "-R",
        "Process the directory used in -f, --filename recursively",
    ),
    (
        "--recursive",
        "Process the directory used in -f, --filename recursively",
    ),
    ("-k", "Process a kustomization directory"),
    ("--kustomize", "Process a kustomization directory"),
    (
        "--remove-extra-permissions",
        "If true, removes extra permissions added to roles",
    ),
    (
        "--remove-extra-subjects",
        "If true, removes extra subjects added to rolebindings",
    ),
    ("--dry-run", "Must be none, client, or server"),
];

const CERTIFICATE_FLAGS: &[Candidate] = &[
    ("--reason", "The reason for the approval or denial"),
    ("--dry-run", "Must be none, client, or server"),
];

const NODE_FLAGS: &[Candidate] = &[("--dry-run", "Must be none, client, or server")];

const DRAIN_FLAGS: &[Candidate] = &[
    ("--ignore-daemonsets", "Ignore DaemonSet-managed pods"),
    (
        "--delete-emptydir-data",
        "Delete pods using local emptyDir storage",
    ),
    (
        "--force",
        "Continue even if there are pods not managed by a controller",
    ),
    (
        "--grace-period",
        "Period of time in seconds given to the resource to terminate",
    ),
    (
        "--disable-eviction",
        "Force drain to use delete rather than eviction",
    ),
    ("--dry-run", "Must be none, client, or server"),
];

const TAINT_FLAGS: &[Candidate] = &[
    ("--overwrite", "If true, allow taints to be overwritten"),
    ("--dry-run", "Must be none, client, or server"),
];

const EDIT_FLAGS: &[Candidate] = &[("--editor", "Editor command to use for editing")];

const LOGS_FLAGS: &[Candidate] = &[
    ("-c", "Container name to stream logs from"),
    ("--container", "Container name to stream logs from"),
    ("--all-containers", "Get all containers' logs in the pod(s)"),
    ("-f", "Specify if the logs should be streamed"),
    ("--follow", "Specify if the logs should be streamed"),
    ("-p", "Return the previous terminated container logs"),
    (
        "--previous",
        "Return the previous terminated container logs",
    ),
    ("--tail", "Lines of recent log file to display"),
    ("--since", "Only return logs newer than a relative duration"),
    ("--since-time", "Only return logs after a specific date"),
    (
        "--timestamps",
        "Include timestamps on each line in the log output",
    ),
    ("--prefix", "Prefix each log line with the log source"),
    ("-l", "Selector (label query) to filter on"),
    ("--selector", "Selector (label query) to filter on"),
    ("--limit-bytes", "Maximum bytes of logs to return"),
    (
        "--ignore-errors",
        "If true, all pods will be logged even if errors occur",
    ),
    (
        "--max-log-requests",
        "Specify maximum number of concurrent logs to follow when using --selector",
    ),
];

const EXEC_FLAGS: &[Candidate] = &[
    ("-c", "Container name to execute in"),
    ("--container", "Container name to execute in"),
    (
        "-i",
        "Pass the stdin of the current process to the container",
    ),
    (
        "--stdin",
        "Pass the stdin of the current process to the container",
    ),
    ("-t", "Allocate a pseudo-TTY"),
    ("--tty", "Allocate a pseudo-TTY"),
    ("-q", "Only print output from the remote session"),
    ("--quiet", "Only print output from the remote session"),
    (
        "--pod-running-timeout",
        "The length of time to wait until a pod is running",
    ),
];

const PORT_FORWARD_FLAGS: &[Candidate] =
    &[("--address", "Addresses to listen on (comma-separated)")];

const CP_FLAGS: &[Candidate] = &[("-c", "Container name"), ("--container", "Container name")];

const DEBUG_FLAGS: &[Candidate] = &[
    ("--image", "Container image to use for debug container"),
    ("--target", "Target process or container to debug"),
    ("-c", "Name of the debug container"),
    ("--container", "Name of the debug container"),
    ("--env", "Environment variables to set in the container"),
];

const PROXY_FLAGS: &[Candidate] = &[
    ("--port", "The port on which to run the proxy"),
    ("--address", "The IP address on which to serve"),
    ("--api-prefix", "The prefix to serve the proxied API under"),
    ("--www", "Also serve static files from the given directory"),
    ("--www-prefix", "Prefix to serve static files under"),
    (
        "--disable-filter",
        "If true, disable request filtering in the proxy",
    ),
];

const BOOL_VALUES: &[Candidate] = &[("true", "Enable"), ("false", "Disable")];

const OUTPUT_FORMATS: &[Candidate] = &[
    ("json", "JSON output"),
    ("yaml", "YAML output"),
    ("name", "Resource names only"),
    ("wide", "Wide table output"),
    ("jsonpath", "Go-style jsonpath expression"),
    ("jsonpath-file", "Go-style jsonpath template file"),
    (
        "jsonpath-as-json",
        "Go-style jsonpath expression rendered as JSON",
    ),
    ("custom-columns", "Custom columns specification"),
    ("custom-columns-file", "Custom columns specification file"),
    ("go-template", "Go text/template source"),
    ("go-template-file", "Go text/template file"),
    ("table", "Human-readable table"),
];

const API_RESOURCES_FORMATS: &[Candidate] = &[
    ("name", "Plain resource names"),
    ("table", "Aligned table"),
    ("wide", "Aligned table including extra columns"),
];

const VERSION_FORMATS: &[Candidate] = &[("json", "JSON output"), ("yaml", "YAML output")];

const DRY_RUN_VALUES: &[Candidate] = &[
    ("none", "Do not dry run"),
    ("client", "Client-side dry run"),
    ("server", "Server-side dry run"),
];

const CASCADE_VALUES: &[Candidate] = &[
    ("background", "Delete dependents in the background"),
    ("foreground", "Delete dependents in the foreground"),
    ("orphan", "Orphan dependents"),
];

const PATCH_TYPES: &[Candidate] = &[
    ("strategic", "Strategic merge patch"),
    ("merge", "RFC 7386 JSON merge patch"),
    ("json", "RFC 6902 JSON patch"),
];

const LOAD_RESTRICTORS: &[Candidate] = &[
    ("LoadRestrictionsRootOnly", "Reject paths outside the root"),
    ("LoadRestrictionsNone", "Allow arbitrary filesystem paths"),
];

const WAIT_CONDITIONS: &[Candidate] = &[
    ("condition=", "Wait for a status condition"),
    ("delete", "Wait for deletion"),
    ("jsonpath=", "Wait for a jsonpath assertion"),
];

const SECRET_TYPES: &[Candidate] = &[
    ("Opaque", "Opaque secret"),
    ("kubernetes.io/tls", "TLS secret"),
    (
        "kubernetes.io/dockerconfigjson",
        "Docker config JSON secret",
    ),
    ("kubernetes.io/basic-auth", "Basic authentication secret"),
];

#[derive(Copy, Clone, Debug, Default)]
struct CompletionGlobals<'a> {
    kubeconfig: Option<&'a str>,
    cache_dir: Option<&'a str>,
    context: Option<&'a str>,
    server: Option<&'a str>,
}

fn command_flags(command: &str) -> &'static [Candidate] {
    match command {
        "get" => GET_FLAGS,
        "apply" => APPLY_FLAGS,
        "delete" => DELETE_FLAGS,
        "patch" => PATCH_FLAGS,
        "create" => CREATE_FLAGS,
        "replace" => REPLACE_FLAGS,
        "diff" => DIFF_FLAGS,
        "wait" => WAIT_FLAGS,
        "label" | "annotate" => META_FLAGS,
        "config" => CONFIG_FLAGS,
        "api-resources" => API_RESOURCES_FLAGS,
        "version" => VERSION_FLAGS,
        "kustomize" => KUSTOMIZE_FLAGS,
        "plugin" => PLUGIN_FLAGS,
        "describe" => DESCRIBE_FLAGS,
        "explain" => EXPLAIN_FLAGS,
        "rollout" => ROLLOUT_FLAGS,
        "scale" => SCALE_FLAGS,
        "autoscale" => AUTOSCALE_FLAGS,
        "set" => SET_FLAGS,
        "expose" => EXPOSE_FLAGS,
        "run" => RUN_FLAGS,
        "top" => TOP_FLAGS,
        "events" => EVENTS_FLAGS,
        "auth" => AUTH_FLAGS,
        "certificate" => CERTIFICATE_FLAGS,
        "cordon" | "uncordon" => NODE_FLAGS,
        "drain" => DRAIN_FLAGS,
        "taint" => TAINT_FLAGS,
        "edit" => EDIT_FLAGS,
        "logs" => LOGS_FLAGS,
        "exec" | "attach" => EXEC_FLAGS,
        "port-forward" => PORT_FORWARD_FLAGS,
        "cp" => CP_FLAGS,
        "debug" => DEBUG_FLAGS,
        "proxy" => PROXY_FLAGS,
        _ => &[],
    }
}

fn command_subcommands(command: &str) -> Option<&'static [Candidate]> {
    match command {
        "config" => Some(CONFIG_SUBCOMMANDS),
        "create" => Some(CREATE_SUBCOMMANDS),
        "completion" => Some(COMPLETION_SUBCOMMANDS),
        "plugin" => Some(PLUGIN_SUBCOMMANDS),
        "rollout" => Some(ROLLOUT_SUBCOMMANDS),
        "set" => Some(SET_SUBCOMMANDS),
        "top" => Some(TOP_SUBCOMMANDS),
        "auth" => Some(AUTH_SUBCOMMANDS),
        "certificate" => Some(CERTIFICATE_SUBCOMMANDS),
        _ => None,
    }
}

fn is_resource_command(command: &str) -> bool {
    matches!(
        command,
        "get"
            | "delete"
            | "patch"
            | "label"
            | "annotate"
            | "wait"
            | "describe"
            | "edit"
            | "scale"
            | "autoscale"
            | "expose"
    )
}

fn global_flag_takes_value(name: &str) -> bool {
    matches!(
        name,
        "--kubeconfig"
            | "--context"
            | "-n"
            | "--namespace"
            | "-s"
            | "--server"
            | "--token"
            | "--request-timeout"
            | "--cache-dir"
    )
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn command_flag_takes_value(command: &str, name: &str) -> bool {
    match command {
        "get" => matches!(
            name,
            "-o" | "--output"
                | "-l"
                | "--selector"
                | "-L"
                | "--label-columns"
                | "--field-selector"
                | "--sort-by"
                | "--subresource"
                | "--chunk-size"
        ),
        "apply" => matches!(
            name,
            "-f" | "--filename"
                | "-k"
                | "--kustomize"
                | "--field-manager"
                | "--dry-run"
                | "--load-restrictor"
                | "-o"
                | "--output"
                | "-l"
                | "--selector"
                | "--prune-allowlist"
        ),
        "delete" => matches!(
            name,
            "-f" | "--filename"
                | "-k"
                | "--kustomize"
                | "--load-restrictor"
                | "-l"
                | "--selector"
                | "--grace-period"
                | "--cascade"
                | "--dry-run"
                | "-o"
                | "--output"
        ),
        "patch" => matches!(
            name,
            "--type"
                | "-p"
                | "--patch"
                | "--patch-file"
                | "--subresource"
                | "--dry-run"
                | "-o"
                | "--output"
        ),
        "create" => matches!(
            name,
            "-f" | "--filename"
                | "--from-literal"
                | "--from-file"
                | "--from-env-file"
                | "--type"
                | "--image"
                | "--replicas"
                | "--port"
                | "--tcp"
                | "--clusterip"
                | "--node-port"
                | "--external-name"
                | "--from"
                | "--schedule"
                | "--restart"
                | "--class"
                | "--rule"
                | "--default-backend"
                | "--verb"
                | "--resource"
                | "--resource-name"
                | "--role"
                | "--clusterrole"
                | "--serviceaccount"
                | "--user"
                | "--group"
                | "--dry-run"
                | "-o"
                | "--output"
        ),
        "replace" => matches!(
            name,
            "-f" | "--filename" | "--subresource" | "--dry-run" | "-o" | "--output"
        ),
        "diff" => matches!(
            name,
            "-f" | "--filename" | "-k" | "--kustomize" | "--load-restrictor" | "--field-manager"
        ),
        "wait" => matches!(name, "--for" | "--timeout" | "-l" | "--selector"),
        "label" | "annotate" => matches!(name, "--dry-run" | "-o" | "--output"),
        "config" => matches!(
            name,
            "--cluster"
                | "--user"
                | "--certificate-authority"
                | "--username"
                | "--password"
                | "--client-certificate"
                | "--client-key"
        ),
        "api-resources" => matches!(
            name,
            "--api-group" | "--verbs" | "--categories" | "--sort-by" | "-o" | "--output"
        ),
        "version" => matches!(name, "-o" | "--output"),
        "kustomize" => matches!(name, "--load-restrictor"),
        "describe" => matches!(name, "-l" | "--selector"),
        "explain" => matches!(name, "--api-version"),
        "rollout" => matches!(name, "--timeout" | "--to-revision" | "--revision"),
        "scale" => matches!(
            name,
            "--replicas" | "--current-replicas" | "--resource-version"
        ),
        "autoscale" => matches!(name, "--min" | "--max" | "--cpu-percent" | "--name"),
        "set" => matches!(
            name,
            "-c" | "--containers" | "--limits" | "--requests" | "--subjects"
        ),
        "expose" => matches!(
            name,
            "--port" | "--target-port" | "--name" | "--protocol" | "--type"
        ),
        "run" => matches!(
            name,
            "--image" | "--port" | "-e" | "--env" | "--restart" | "--dry-run"
        ),
        "top" => matches!(name, "--sort-by"),
        "events" => matches!(name, "--for" | "--types" | "--sort-by"),
        "auth" => matches!(
            name,
            "--as" | "-f" | "--filename" | "-k" | "--kustomize" | "--dry-run"
        ),
        "certificate" => matches!(name, "--reason" | "--dry-run"),
        "cordon" | "uncordon" | "taint" | "edit" => matches!(name, "--dry-run" | "--editor"),
        "drain" => matches!(name, "--grace-period" | "--dry-run"),
        "logs" => matches!(
            name,
            "-c" | "--container"
                | "--tail"
                | "--since"
                | "--since-time"
                | "-l"
                | "--selector"
                | "--limit-bytes"
                | "--max-log-requests"
        ),
        "exec" | "attach" => matches!(name, "-c" | "--container" | "--pod-running-timeout"),
        "port-forward" => matches!(name, "--address"),
        "cp" | "debug" => matches!(
            name,
            "-c" | "--container" | "--image" | "--target" | "--env"
        ),
        "proxy" => matches!(
            name,
            "--port" | "--address" | "--api-prefix" | "--www" | "--www-prefix"
        ),
        _ => false,
    }
}

fn flag_name(token: &str) -> (&str, bool) {
    match token.split_once('=') {
        Some((name, _)) => (name, true),
        None => (token, false),
    }
}

fn inline_value<'a>(token: &'a str, name: &str) -> Option<&'a str> {
    token
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix('='))
}

fn write_bytes(out: &mut impl Write, bytes: &[u8]) -> Result<(), KctlError> {
    out.write_all(bytes)
        .map_err(|error| err_cold(1, format!("write failed: {error}")))
}

fn write_candidate(
    out: &mut impl Write,
    value: &str,
    description: Option<&str>,
    no_desc: bool,
) -> Result<(), KctlError> {
    write_bytes(out, value.as_bytes())?;
    if !no_desc {
        if let Some(desc) = description {
            write_bytes(out, b"\t")?;
            write_bytes(out, desc.as_bytes())?;
        }
    }
    write_bytes(out, b"\n")
}

fn write_candidates(
    out: &mut impl Write,
    candidates: &[Candidate],
    prefix: &str,
    no_desc: bool,
) -> Result<usize, KctlError> {
    let mut count = 0usize;
    for &(name, desc) in candidates {
        if name.starts_with(prefix) {
            write_candidate(out, name, Some(desc), no_desc)?;
            count += 1;
        }
    }
    Ok(count)
}

fn write_flag_values(
    out: &mut impl Write,
    inline_flag: Option<&str>,
    values: &[Candidate],
    prefix: &str,
    no_desc: bool,
) -> Result<(), KctlError> {
    for &(value, desc) in values {
        if value.starts_with(prefix) {
            if let Some(flag) = inline_flag {
                write_bytes(out, flag.as_bytes())?;
                write_bytes(out, b"=")?;
            }
            write_candidate(out, value, Some(desc), no_desc)?;
        }
    }
    Ok(())
}

fn load_cached_mapper(
    kubeconfig: Option<&str>,
    cache_dir: Option<&str>,
    context: Option<&str>,
    server: Option<&str>,
) -> Option<RestMapper> {
    let config = load_with_explicit(kubeconfig.map(Path::new)).ok()?;
    let overrides = Overrides {
        context: context.map(str::to_owned),
        server: server.map(str::to_owned),
        ..Overrides::default()
    };
    let resolved = resolve_context(&config, &overrides).ok()?;
    let dir = match cache_dir {
        Some(dir) => std::path::PathBuf::from(dir),
        None => {
            std::path::PathBuf::from(std::env::var_os("HOME").filter(|value| !value.is_empty())?)
                .join(".kube")
                .join("cache")
                .join("kctl")
        }
    };
    let path = cache_path_for_server(&dir, &resolved.server);
    let snapshot = load_cache(&path, u64::MAX, 0).ok().flatten()?;
    Some(RestMapper::from_snapshot(&snapshot))
}

fn ambient_mapper() -> &'static RestMapper {
    static MAPPER: OnceLock<RestMapper> = OnceLock::new();
    MAPPER.get_or_init(|| {
        load_cached_mapper(None, None, None, None).unwrap_or_else(RestMapper::builtin_offline)
    })
}

fn complete_resources(
    globals: CompletionGlobals<'_>,
    prefix: &str,
    no_desc: bool,
    out: &mut impl Write,
) -> Result<(), KctlError> {
    let use_ambient = globals.kubeconfig.is_none()
        && globals.cache_dir.is_none()
        && globals.context.is_none()
        && globals.server.is_none();
    if use_ambient {
        return write_resource_candidates(ambient_mapper(), prefix, no_desc, out);
    }
    if let Some(mapper) = load_cached_mapper(
        globals.kubeconfig,
        globals.cache_dir,
        globals.context,
        globals.server,
    ) {
        return write_resource_candidates(&mapper, prefix, no_desc, out);
    }
    let mapper = RestMapper::builtin_offline();
    write_resource_candidates(&mapper, prefix, no_desc, out)
}

fn write_resource_candidates(
    mapper: &RestMapper,
    prefix: &str,
    no_desc: bool,
    out: &mut impl Write,
) -> Result<(), KctlError> {
    for resource in mapper.list_resources() {
        for candidate in resource_candidates(resource) {
            if candidate.starts_with(prefix) {
                write_candidate(out, candidate, Some(resource.kind.as_str()), no_desc)?;
            }
        }
    }
    if "all".starts_with(prefix) {
        write_candidate(out, "all", Some("All resources"), no_desc)?;
    }
    Ok(())
}

fn resource_candidates(resource: &ApiResource) -> impl Iterator<Item = &str> {
    std::iter::once(resource.resource.as_str())
        .chain(std::iter::once(resource.singular_name.as_str()))
        .chain(resource.short_names.iter().map(String::as_str))
}

fn complete_context_names(
    globals: CompletionGlobals<'_>,
    prefix: &str,
    no_desc: bool,
    out: &mut impl Write,
) -> Result<(), KctlError> {
    let config: KubeConfig = match load_with_explicit(globals.kubeconfig.map(Path::new)) {
        Ok(config) => config,
        Err(_) => return Ok(()),
    };
    let contexts: &BTreeMap<String, kctl_kubeconfig::ContextConfig> = &config.contexts;
    for (name, context) in contexts {
        if name.starts_with(prefix) {
            let description = if context.cluster.is_empty() {
                None
            } else {
                Some(context.cluster.as_str())
            };
            write_candidate(out, name, description, no_desc)?;
        }
    }
    Ok(())
}

fn flag_values_for(command: &str, flag: &str) -> Option<&'static [Candidate]> {
    match flag {
        "-o" | "--output" => match command {
            "api-resources" => Some(API_RESOURCES_FORMATS),
            "version" => Some(VERSION_FORMATS),
            _ => Some(OUTPUT_FORMATS),
        },
        "--dry-run" => Some(DRY_RUN_VALUES),
        "--cascade" => Some(CASCADE_VALUES),
        "--type" if command == "patch" => Some(PATCH_TYPES),
        "--type" if command == "create" => Some(SECRET_TYPES),
        "--load-restrictor" => Some(LOAD_RESTRICTORS),
        "--for" if command == "wait" => Some(WAIT_CONDITIONS),
        "--protocol" if command == "expose" => Some(&[
            ("TCP", "Transmission Control Protocol"),
            ("UDP", "User Datagram Protocol"),
        ]),
        "--type" if command == "expose" => Some(&[
            ("ClusterIP", "Expose the service on a cluster-internal IP"),
            (
                "NodePort",
                "Expose the service on each Node's IP at a static port",
            ),
            (
                "LoadBalancer",
                "Expose the service externally using a cloud load balancer",
            ),
        ]),
        "--restart" if command == "run" => Some(&[
            ("Always", "Always restart the container"),
            ("OnFailure", "Restart only on failure"),
            ("Never", "Never restart the container"),
        ]),
        "--restart" if command == "create" => Some(&[
            ("OnFailure", "Restart only on failure"),
            ("Never", "Never restart the container"),
        ]),
        "--timestamps" | "--prefix" | "--follow" | "--all-containers" | "--previous"
            if command == "logs" =>
        {
            Some(BOOL_VALUES)
        }
        _ => None,
    }
}

fn flag_wants_file(flag: &str) -> bool {
    matches!(
        flag,
        "--kubeconfig"
            | "-f"
            | "--filename"
            | "-k"
            | "--kustomize"
            | "--patch-file"
            | "--from-file"
            | "--from-env-file"
            | "--client-certificate"
            | "--client-key"
            | "--certificate-authority"
    )
}

fn complete_flag_value(
    command: &str,
    flag: &str,
    inline_flag: Option<&str>,
    globals: CompletionGlobals<'_>,
    prefix: &str,
    no_desc: bool,
    out: &mut impl Write,
) -> Result<u8, KctlError> {
    if flag == "--context" {
        complete_context_names(globals, prefix, no_desc, out)?;
        return Ok(DIRECTIVE_NO_FILE_COMP);
    }
    if flag_wants_file(flag) {
        return Ok(DIRECTIVE_DEFAULT);
    }
    if let Some(values) = flag_values_for(command, flag) {
        write_flag_values(out, inline_flag, values, prefix, no_desc)?;
        return Ok(DIRECTIVE_NO_FILE_COMP);
    }
    Ok(DIRECTIVE_NO_FILE_COMP)
}

fn complete_flags(
    command: Option<&str>,
    prefix: &str,
    no_desc: bool,
    out: &mut impl Write,
) -> Result<(), KctlError> {
    if let Some(command) = command {
        write_candidates(out, command_flags(command), prefix, no_desc)?;
    }
    write_candidates(out, GLOBAL_FLAGS, prefix, no_desc)?;
    Ok(())
}

struct CompletionScan<'a> {
    command: Option<&'a str>,
    subcommand: Option<&'a str>,
    positionals: usize,
    pending_flag: Option<&'a str>,
    globals: CompletionGlobals<'a>,
}

fn record_global_value<'a>(globals: &mut CompletionGlobals<'a>, name: &str, value: &'a str) {
    match name {
        "--kubeconfig" => globals.kubeconfig = Some(value),
        "--cache-dir" => globals.cache_dir = Some(value),
        "--context" => globals.context = Some(value),
        "--server" | "-s" => globals.server = Some(value),
        _ => {}
    }
}

fn scan_preceding<'a>(preceding: &'a [&'a str]) -> CompletionScan<'a> {
    let mut scan = CompletionScan {
        command: None,
        subcommand: None,
        positionals: 0,
        pending_flag: None,
        globals: CompletionGlobals::default(),
    };
    let mut idx = 0usize;
    let mut after_double_dash = false;
    while let Some(&token) = preceding.get(idx) {
        if after_double_dash {
            push_positional_or_command(&mut scan, token);
            idx += 1;
            continue;
        }
        if token == "--" {
            after_double_dash = true;
            idx += 1;
            continue;
        }
        if token.starts_with('-') && token != "-" {
            let (name, has_inline) = flag_name(token);
            if let Some(value) = inline_value(token, name) {
                record_global_value(&mut scan.globals, name, value);
            }
            let takes_value = match scan.command {
                None => global_flag_takes_value(name),
                Some(command) => {
                    global_flag_takes_value(name) || command_flag_takes_value(command, name)
                }
            };
            if takes_value && !has_inline {
                if let Some(&value) = preceding.get(idx + 1) {
                    if global_flag_takes_value(name) {
                        record_global_value(&mut scan.globals, name, value);
                    }
                    idx += 2;
                } else {
                    scan.pending_flag = Some(name);
                    idx += 1;
                }
            } else {
                idx += 1;
            }
            continue;
        }
        push_positional_or_command(&mut scan, token);
        idx += 1;
    }
    scan
}

fn push_positional_or_command<'a>(scan: &mut CompletionScan<'a>, token: &'a str) {
    if scan.command.is_none() {
        scan.command = Some(token);
    } else if scan.command.and_then(command_subcommands).is_some() && scan.subcommand.is_none() {
        scan.subcommand = Some(token);
    } else {
        scan.positionals += 1;
    }
}

fn write_directive(
    directive: u8,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<(), KctlError> {
    if directive == DIRECTIVE_NO_FILE_COMP {
        write_bytes(out, b":4\n")?;
        drop(err.write_all(b"Completion ended with directive: ShellCompDirectiveNoFileComp\n"));
    } else {
        write_bytes(out, b":0\n")?;
        drop(err.write_all(b"Completion ended with directive: ShellCompDirectiveDefault\n"));
    }
    Ok(())
}

/// Runs Cobra-compatible `__complete` / `__completeNoDesc` completion.
///
/// # Errors
/// Returns a cold boxed error when writing output fails.
pub fn run_complete<W: Write, E: Write>(
    request: CompleteRequest<'_>,
    out: &mut W,
    err: &mut E,
) -> Result<(), KctlError> {
    let (preceding, to_complete) = match request.argv.split_last() {
        Some((last, rest)) => (rest, *last),
        None => (&[][..], ""),
    };
    let no_desc = request.no_desc;
    let scan = scan_preceding(preceding);
    let directive = complete_inner(&scan, to_complete, no_desc, out)?;
    write_directive(directive, out, err)
}

#[allow(clippy::too_many_lines)]
fn complete_inner(
    scan: &CompletionScan<'_>,
    to_complete: &str,
    no_desc: bool,
    out: &mut impl Write,
) -> Result<u8, KctlError> {
    let command = scan.command;
    if let Some(flag) = scan.pending_flag {
        return complete_flag_value(
            command.unwrap_or(""),
            flag,
            None,
            scan.globals,
            to_complete,
            no_desc,
            out,
        );
    }
    if to_complete.starts_with('-') {
        if let Some((name, raw_value)) = to_complete.split_once('=') {
            let cmd = command.unwrap_or("");
            if global_flag_takes_value(name) || command_flag_takes_value(cmd, name) {
                return complete_flag_value(
                    cmd,
                    name,
                    Some(name),
                    scan.globals,
                    raw_value,
                    no_desc,
                    out,
                );
            }
        }
        complete_flags(command, to_complete, no_desc, out)?;
        return Ok(DIRECTIVE_NO_FILE_COMP);
    }
    let Some(command) = command else {
        write_candidates(out, COMMANDS, to_complete, no_desc)?;
        return Ok(DIRECTIVE_NO_FILE_COMP);
    };
    if command == "help" {
        write_candidates(out, COMMANDS, to_complete, no_desc)?;
        return Ok(DIRECTIVE_NO_FILE_COMP);
    }
    if let Some(subcommands) = command_subcommands(command) {
        if scan.subcommand.is_none() {
            write_candidates(out, subcommands, to_complete, no_desc)?;
            return Ok(DIRECTIVE_NO_FILE_COMP);
        }
        return complete_subcommand(
            command,
            scan.subcommand.unwrap_or(""),
            scan,
            to_complete,
            no_desc,
            out,
        );
    }
    if is_resource_command(command) {
        if scan.positionals == 0 {
            complete_resources(scan.globals, to_complete, no_desc, out)?;
        }
        return Ok(DIRECTIVE_NO_FILE_COMP);
    }
    if command == "completion" {
        write_candidates(out, COMPLETION_SUBCOMMANDS, to_complete, no_desc)?;
        return Ok(DIRECTIVE_NO_FILE_COMP);
    }
    if matches!(command, "kustomize" | "diff" | "apply" | "api-resources") {
        return Ok(if to_complete.is_empty() {
            DIRECTIVE_DEFAULT
        } else {
            DIRECTIVE_NO_FILE_COMP
        });
    }
    Ok(DIRECTIVE_NO_FILE_COMP)
}

fn complete_subcommand(
    command: &str,
    subcommand: &str,
    scan: &CompletionScan<'_>,
    to_complete: &str,
    no_desc: bool,
    out: &mut impl Write,
) -> Result<u8, KctlError> {
    match (command, subcommand) {
        ("config", "use-context" | "set-context") if scan.positionals == 0 => {
            complete_context_names(scan.globals, to_complete, no_desc, out)?;
            Ok(DIRECTIVE_NO_FILE_COMP)
        }
        ("create", "secret") if scan.positionals == 0 => {
            write_candidates(out, GENERIC_SECRET_SUBCOMMAND, to_complete, no_desc)?;
            Ok(DIRECTIVE_NO_FILE_COMP)
        }
        ("rollout" | "set" | "top" | "auth" | "certificate", _) if scan.positionals == 0 => {
            if matches!(command, "rollout" | "set") {
                complete_resources(scan.globals, to_complete, no_desc, out)?;
            }
            Ok(DIRECTIVE_NO_FILE_COMP)
        }
        ("completion", _) => Ok(DIRECTIVE_DEFAULT),
        _ => Ok(DIRECTIVE_NO_FILE_COMP),
    }
}

/// Writes a shell completion hook script that delegates to `<bin> __complete`.
///
/// # Errors
/// Returns a cold boxed error when writing output fails.
pub fn write_script(
    shell: CompletionShell,
    bin: &str,
    out: &mut impl Write,
) -> Result<(), KctlError> {
    match shell {
        CompletionShell::Bash => write_bash_script(bin, out),
        CompletionShell::Zsh => write_zsh_script(bin, out),
        CompletionShell::Fish => write_fish_script(bin, out),
        CompletionShell::PowerShell => write_powershell_script(bin, out),
    }
}

fn write_bash_script(bin: &str, out: &mut impl Write) -> Result<(), KctlError> {
    let function = format!("_{}_completion", sanitize_ident(bin));
    write_bytes(out, b"# bash completion V2 for ")?;
    write_bytes(out, bin.as_bytes())?;
    write_bytes(out, b"\n")?;
    write_bytes(out, function.as_bytes())?;
    write_bytes(
        out,
        b"() {\n\
    local cur cword i\n\
    local -a words args completions\n\
    words=(\"${COMP_WORDS[@]}\")\n\
    cword=$COMP_CWORD\n\
    cur=\"${COMP_WORDS[COMP_CWORD]}\"\n\
    for ((i=1; i<=cword; i++)); do\n\
        args+=(\"${words[i]}\")\n\
    done\n\
    if [[ \"${#args[@]}\" -eq 0 ]]; then\n\
        args=(\"\")\n\
    fi\n\
    local out line directive=0\n\
    out=\"$(\"${words[0]}\" __complete \"${args[@]}\" 2>/dev/null)\"\n\
    while IFS= read -r line; do\n\
        if [[ \"$line\" == :* ]]; then\n\
            directive=\"${line#:}\"\n\
            continue\n\
        fi\n\
        completions+=(\"${line%%$'\\t'*}\")\n\
    done <<< \"$out\"\n\
    COMPREPLY=()\n\
    if [[ \"${#completions[@]}\" -gt 0 ]]; then\n\
        COMPREPLY=($(compgen -W \"${completions[*]}\" -- \"$cur\"))\n\
    fi\n\
    if [[ $((directive & 4)) -ne 0 ]]; then\n\
        compopt +o default 2>/dev/null || true\n\
    fi\n\
}\n",
    )?;
    write_bytes(out, b"complete -o default -F ")?;
    write_bytes(out, function.as_bytes())?;
    write_bytes(out, b" ")?;
    write_bytes(out, bin.as_bytes())?;
    write_bytes(out, b"\n")
}

fn write_zsh_script(bin: &str, out: &mut impl Write) -> Result<(), KctlError> {
    let function = format!("_{}_completion", sanitize_ident(bin));
    write_bytes(out, b"#compdef ")?;
    write_bytes(out, bin.as_bytes())?;
    write_bytes(out, b"\n")?;
    write_bytes(out, function.as_bytes())?;
    write_bytes(
        out,
        b"() {\n\
    local -a args completions\n\
    local line directive=0 out\n\
    args=(\"${words[@]:1}\")\n\
    if [[ ${#args[@]} -eq 0 ]]; then\n\
        args=(\"\")\n\
    fi\n\
    out=\"$(${words[1]} __complete \"${args[@]}\" 2>/dev/null)\"\n\
    completions=()\n\
    for line in ${(f)out}; do\n\
        if [[ \"$line\" == :* ]]; then\n\
            directive=\"${line#:}\"\n\
            continue\n\
        fi\n\
        completions+=(\"${line%%$'\\t'*}\")\n\
    done\n\
    if (( ${#completions[@]} > 0 )); then\n\
        compadd -a completions\n\
    fi\n\
    if (( ! (directive & 4) )); then\n\
        _files\n\
    fi\n\
}\n",
    )?;
    write_bytes(out, b"compdef ")?;
    write_bytes(out, function.as_bytes())?;
    write_bytes(out, b" ")?;
    write_bytes(out, bin.as_bytes())?;
    write_bytes(out, b"\n")
}

fn write_fish_script(bin: &str, out: &mut impl Write) -> Result<(), KctlError> {
    write_bytes(out, b"# fish completion for ")?;
    write_bytes(out, bin.as_bytes())?;
    write_bytes(
        out,
        b"\nfunction __kctl_completion\n\
    set -l tokens (commandline -opc)\n\
    set -l cur (commandline -ct)\n\
    set -l args $tokens[2..-1]\n\
    if test -z \"$cur\"\n\
        set args $args \"\"\n\
    else\n\
        set args $args $cur\n\
    end\n\
    set -l out ($tokens[1] __complete $args 2>/dev/null)\n\
    for line in $out\n\
        if string match -q ':*' -- $line\n\
            continue\n\
        end\n\
        set -l candidate (string split -m1 \\t -- $line)[1]\n\
        printf '%s\\n' $candidate\n\
    end\n\
end\ncomplete -c ",
    )?;
    write_bytes(out, bin.as_bytes())?;
    write_bytes(out, b" -f -a '(__kctl_completion)'\n")
}

fn write_powershell_script(bin: &str, out: &mut impl Write) -> Result<(), KctlError> {
    write_bytes(out, b"# PowerShell completion for ")?;
    write_bytes(out, bin.as_bytes())?;
    write_bytes(out, b"\nRegister-ArgumentCompleter -Native -CommandName '")?;
    write_bytes(out, bin.as_bytes())?;
    write_bytes(
        out,
        b"' -ScriptBlock {\n\
    param($wordToComplete, $commandAst, $cursorPosition)\n\
    $elements = $commandAst.CommandElements\n\
    $compArgs = @()\n\
    for ($i = 1; $i -lt $elements.Count; $i++) {\n\
        $element = $elements[$i]\n\
        if ($element -is [System.Management.Automation.Language.StringConstantExpressionAst]) {\n\
            $compArgs += $element.Value\n\
        } else {\n\
            $compArgs += $element.Extent.Text\n\
        }\n\
    }\n\
    if ($compArgs.Count -eq 0) {\n\
        $compArgs += $wordToComplete\n\
    } else {\n\
        $compArgs[$compArgs.Count - 1] = $wordToComplete\n\
    }\n\
    $out = & '",
    )?;
    write_bytes(out, bin.as_bytes())?;
    write_bytes(
        out,
        b"' __complete @compArgs 2>$null\n\
    foreach ($line in $out) {\n\
        if ($line -match '^:') { continue }\n\
        $parts = $line -split \"`t\", 2\n\
        $name = $parts[0]\n\
        $desc = if ($parts.Count -gt 1) { $parts[1] } else { $name }\n\
        [System.Management.Automation.CompletionResult]::new($name, $name, 'ParameterValue', $desc)\n\
    }\n\
}\n",
    )
}

fn sanitize_ident(bin: &str) -> String {
    let mut out = String::with_capacity(bin.len());
    for ch in bin.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("kctl");
    }
    out
}
