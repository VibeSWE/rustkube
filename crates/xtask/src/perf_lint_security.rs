//! Security, reliability, `PERF-ALLOW` validation, and cold-crate ratchet
//! extensions for `cargo xtask perf-lint`.

use std::collections::{BTreeMap, BTreeSet};

use crate::perf_lint::{
    CrateMeta, FileCtx, Finding, PerfRuleId, Severity, TokKind, Token, collect_fn_body_ranges,
    enclosing_fn_body, find_fn_body_braces, find_loop_body_open, find_semi, find_stmt_start_line,
    is_impl_or_hrtb_for, is_outer_attr_start, skip_optional_turbofish, split_top_level_commas,
};

/// Critical durability, availability, concurrency, and security WARN rules
/// ratcheted workspace-wide across ALL shipped non-hot crates via
/// [`crate::perf_lint_baseline::COLD_WARN_BASELINE`].
///
/// Hot crates are already ratcheted for every WARN rule in `HOT_WARN_BASELINE`.
pub const CRITICAL_COLD_RATCHET_RULES: &[PerfRuleId] = &[
    PerfRuleId::UnfsyncedDirRename,
    PerfRuleId::IgnoredDurableWrite,
    PerfRuleId::LargeEnumAllowWithoutSizeAssert,
    PerfRuleId::AllocUnderLock,
    PerfRuleId::TokioSyncLock,
    PerfRuleId::SpawnInLoop,
    PerfRuleId::UnboundedOsThreadStack,
    PerfRuleId::FastPollingTimer,
    PerfRuleId::UnboundedBodyCollect,
    PerfRuleId::UnboundedAcceptLoop,
    PerfRuleId::UnboundedSubprocess,
    PerfRuleId::SecretDeriveDebug,
    PerfRuleId::UnpinnedFsConfinement,
];

/// Returns `true` if `rule` is enforced in the workspace-wide cold-crate ratchet.
#[must_use]
pub fn is_critical_cold_ratchet_rule(rule: PerfRuleId) -> bool {
    CRITICAL_COLD_RATCHET_RULES.contains(&rule)
}

/// Counts critical WARN findings per `(shipped non-hot crate, rule)` pair.
#[must_use]
pub fn cold_warn_counts(
    findings: &[Finding],
    crates: &[CrateMeta],
    hot_crates: &BTreeSet<String>,
) -> BTreeMap<(String, &'static str), usize> {
    let shipped_cold: BTreeSet<&str> = crates
        .iter()
        .filter(|c| c.is_shipped && !hot_crates.contains(&c.name))
        .map(|c| c.name.as_str())
        .collect();
    let mut counts = BTreeMap::new();
    for f in findings {
        if f.severity == Severity::Warn
            && is_critical_cold_ratchet_rule(f.rule)
            && shipped_cold.contains(f.crate_name.as_str())
        {
            *counts
                .entry((f.crate_name.clone(), f.rule.as_str()))
                .or_insert(0usize) += 1;
        }
    }
    counts
}

/// Compares critical WARN counts in shipped cold crates against `baseline`
/// (`(crate, rule, max)`; pairs absent from it allow 0).
#[must_use]
pub fn apply_cold_warn_ratchet(
    findings: &[Finding],
    crates: &[CrateMeta],
    hot_crates: &BTreeSet<String>,
    baseline: &[(&str, &str, usize)],
) -> (Vec<String>, Vec<String>) {
    let counts = cold_warn_counts(findings, crates, hot_crates);
    let allowed: BTreeMap<(&str, &str), usize> =
        baseline.iter().map(|&(c, r, n)| ((c, r), n)).collect();
    let mut violations = Vec::new();
    let mut notes = Vec::new();
    for ((krate, rule), &n) in &counts {
        let max = allowed.get(&(krate.as_str(), *rule)).copied().unwrap_or(0);
        if n > max {
            violations.push(format!(
                "shipped crate `{krate}` [{rule}]: {n} critical WARN finding(s) > cold ratchet baseline {max}"
            ));
        }
    }
    for (&(krate, rule), &max) in &allowed {
        let n = counts.get(&(krate.to_owned(), rule)).copied().unwrap_or(0);
        if n < max {
            notes.push(format!(
                "ratchet: shipped crate `{krate}` [{rule}] is down to {n} (baseline {max}); tighten with `cargo xtask perf-lint --write-baseline`"
            ));
        }
    }
    (violations, notes)
}

/// Runs all security/reliability rules plus `PERF-ALLOW(<id>)` validation on a file.
pub(crate) fn analyze_security_and_suppressions(ctx: &mut FileCtx<'_>) {
    check_unknown_perf_allow_ids(ctx);
    check_unbounded_body_collect(ctx);
    check_unbounded_accept_loop(ctx);
    check_unbounded_subprocess(ctx);
    check_secret_derive_debug(ctx);
    check_unpinned_fs_confinement(ctx);
}

// ============================================================================
// Suppression ID Validation: `unknown-perf-allow-id` (ERROR)
// ============================================================================

fn check_unknown_perf_allow_ids(ctx: &mut FileCtx<'_>) {
    for (&line, comments) in &ctx.lexed.comments_by_line {
        for comment in comments {
            let mut search = comment.as_str();
            while let Some(pos) = search.find("PERF-ALLOW(") {
                let after_open = &search[pos + "PERF-ALLOW(".len()..];
                let Some(close) = after_open.find(')') else {
                    break;
                };
                let id = after_open[..close].trim();
                let is_placeholder = id.starts_with('<') && id.ends_with('>');
                if !is_placeholder && PerfRuleId::from_str_id(id).is_none() {
                    ctx.findings.push(Finding {
                        rule: PerfRuleId::UnknownPerfAllowId,
                        severity: PerfRuleId::UnknownPerfAllowId.severity(),
                        crate_name: ctx.krate.name.clone(),
                        file: ctx.rel_path.to_path_buf(),
                        line,
                        message: format!(
                            "unknown `PERF-ALLOW({id})` rule ID; fix the typo or remove the stale suppression"
                        ),
                    });
                }
                search = &after_open[close + 1..];
            }
        }
    }
}

// ============================================================================
// Security Rule 1: `unbounded-body-collect` (WARN, ratcheted workspace-wide)
// ============================================================================

fn check_unbounded_body_collect(ctx: &mut FileCtx<'_>) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let mut i = 0usize;
    while i < tokens.len() {
        if ctx.lexed.in_test[i] || tokens[i].text != "fn" {
            i += 1;
            continue;
        }
        let Some((open, close)) = find_fn_body_braces(tokens, matching, i) else {
            i += 1;
            continue;
        };
        let fn_line = tokens[i].line;
        let body = &tokens[open + 1..close];
        if !body_has_limited_new(body) {
            let mut j = 0usize;
            while j < body.len() {
                if ctx.lexed.in_test[open + 1 + j] {
                    j += 1;
                    continue;
                }
                // Direct chain: `.into_body().collect()`
                if body[j].text == "."
                    && body.get(j + 1).is_some_and(|t| t.text == "into_body")
                    && body
                        .get(j + 2)
                        .is_some_and(|t| t.kind == TokKind::OpenParen)
                    && body
                        .get(j + 3)
                        .is_some_and(|t| t.kind == TokKind::CloseParen)
                    && body.get(j + 4).is_some_and(|t| t.text == ".")
                    && body.get(j + 5).is_some_and(|t| t.text == "collect")
                {
                    let after_collect = skip_optional_turbofish(body, j + 6);
                    if body
                        .get(after_collect)
                        .is_some_and(|t| t.kind == TokKind::OpenParen)
                    {
                        let stmt_line = find_stmt_start_line(tokens, open + 1 + j);
                        ctx.emit(
                            PerfRuleId::UnboundedBodyCollect,
                            body[j + 1].line,
                            Some(stmt_line.min(fn_line)),
                            "`.into_body().collect()` buffers an unbounded HTTP body in memory; wrap with `http_body_util::Limited::new(body, max_bytes)` first".to_owned(),
                        );
                        j = after_collect + 1;
                        continue;
                    }
                }
                j += 1;
            }
        }
        i = close + 1;
    }
}

fn body_has_limited_new(body: &[Token]) -> bool {
    body.windows(3).any(|w| {
        w[0].kind == TokKind::Ident
            && w[0].text == "Limited"
            && w[1].text == "::"
            && w[2].kind == TokKind::Ident
            && w[2].text == "new"
    })
}

// ============================================================================
// Security Rule 2: `unbounded-accept-loop` (WARN, ratcheted workspace-wide)
// ============================================================================

fn check_unbounded_accept_loop(ctx: &mut FileCtx<'_>) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let mut i = 0usize;
    while i < tokens.len() {
        if ctx.lexed.in_test[i] {
            i += 1;
            continue;
        }
        if tokens[i].kind == TokKind::Ident && matches!(tokens[i].text.as_str(), "loop" | "while") {
            let loop_line = tokens[i].line;
            let Some(body_open) = find_loop_body_open(tokens, matching, i) else {
                i += 1;
                continue;
            };
            let Some(body_close) = matching[body_open] else {
                i += 1;
                continue;
            };
            scan_accept_loop_body(ctx, loop_line, body_open, body_close);
        }
        i += 1;
    }
}

fn scan_accept_loop_body(
    ctx: &mut FileCtx<'_>,
    loop_line: usize,
    body_open: usize,
    body_close: usize,
) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let mut accept_line: Option<usize> = None;
    let mut has_cap = false;
    let mut has_backoff = false;

    let mut i = body_open + 1;
    while i < body_close {
        if ctx.lexed.in_test[i] {
            i += 1;
            continue;
        }
        // Skip nested loops (checked in their own visit).
        if tokens[i].kind == TokKind::Ident
            && matches!(tokens[i].text.as_str(), "for" | "while" | "loop")
            && !(tokens[i].text == "for" && is_impl_or_hrtb_for(tokens, i))
        {
            if let Some(nested_open) = find_loop_body_open(tokens, matching, i) {
                if let Some(nested_close) = matching[nested_open] {
                    i = nested_close + 1;
                    continue;
                }
            }
        }
        // Match `.accept().await` or `.accept()` inside a `select!` arm.
        if tokens[i].text == "."
            && tokens.get(i + 1).is_some_and(|t| t.text == "accept")
            && tokens
                .get(i + 2)
                .is_some_and(|t| t.kind == TokKind::OpenParen)
            && tokens
                .get(i + 3)
                .is_some_and(|t| t.kind == TokKind::CloseParen)
        {
            let awaited = tokens.get(i + 4).is_some_and(|t| t.text == ".")
                && tokens.get(i + 5).is_some_and(|t| t.text == "await");
            if awaited && accept_line.is_none() {
                accept_line = Some(tokens[i + 1].line);
            }
        }
        if tokens[i].kind == TokKind::Ident {
            let text = tokens[i].text.as_str();
            let lower = text.to_ascii_lowercase();
            if matches!(
                text,
                "Semaphore"
                    | "acquire_owned"
                    | "try_acquire"
                    | "try_acquire_owned"
                    | "acquire_many"
                    | "acquire_many_owned"
            ) || lower.contains("semaphore")
                || lower.contains("conn_limit")
                || lower.contains("max_conn")
                || lower.contains("connection_limit")
                || lower.contains("active_conn")
                || lower.contains("conn_permits")
                || lower.contains("permit")
            {
                has_cap = true;
            }
            if matches!(text, "sleep" | "sleep_until" | "yield_now")
                || lower.contains("backoff")
                || (text == "from_millis" || text == "from_secs")
            {
                has_backoff = true;
            }
        }
        i += 1;
    }

    if let Some(line) = accept_line {
        let missing = match (has_cap, has_backoff) {
            (false, false) => Some("a `Semaphore`/connection cap and accept-error backoff"),
            (false, true) => Some("a `Semaphore`/connection cap"),
            (true, false) => Some("accept-error backoff (`sleep`/backoff on EMFILE/ENFILE)"),
            (true, true) => None,
        };
        if let Some(missing) = missing {
            ctx.emit(
                PerfRuleId::UnboundedAcceptLoop,
                line,
                Some(loop_line),
                format!(
                    "`accept().await` loop lacks {missing}; bound concurrent connections with a `Semaphore` and sleep briefly on transient accept errors"
                ),
            );
        }
    }
}

// ============================================================================
// Security Rule 3: `unbounded-subprocess` (WARN, ratcheted workspace-wide)
// ============================================================================

fn is_node_or_server_crate(krate: &CrateMeta) -> bool {
    if !krate.is_shipped {
        return false;
    }
    let name = krate.name.as_str();
    name == "rustkube"
        || name.starts_with("rustkube-")
        || name.starts_with("rk-kubelet")
        || name.starts_with("rk-apiserver")
        || name.starts_with("rk-csi-")
        || name == "rk-cni"
        || name.starts_with("rk-proxy")
        || name.starts_with("rk-controller")
        || name.starts_with("rk-volume-")
        || name == "rk-lb"
        || name.starts_with("rk-netpol")
        || name == "rk-mount"
        || name == "rk-projected"
        || name == "rk-device-plugin"
}

fn check_unbounded_subprocess(ctx: &mut FileCtx<'_>) {
    if !is_node_or_server_crate(ctx.krate) {
        return;
    }
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let file_uses_command = file_mentions_command(tokens, &ctx.lexed.in_test);
    if !file_uses_command {
        return;
    }

    let mut i = 0usize;
    while i < tokens.len() {
        if ctx.lexed.in_test[i] || tokens[i].text != "fn" {
            i += 1;
            continue;
        }
        let Some((open, close)) = find_fn_body_braces(tokens, matching, i) else {
            i += 1;
            continue;
        };
        let fn_line = tokens[i].line;
        let body = &tokens[open + 1..close];
        if !body_has_subprocess_timeout(body) {
            let fn_mentions_command = body.iter().any(|t| {
                t.kind == TokKind::Ident
                    && (t.text == "Command" || t.text == "wait_with_output" || t.text == "cmd")
            });
            if fn_mentions_command {
                for (off, tok) in body.iter().enumerate() {
                    if ctx.lexed.in_test[open + 1 + off] || tok.text != "." {
                        continue;
                    }
                    let Some(method) = body.get(off + 1) else {
                        continue;
                    };
                    if method.kind == TokKind::Ident
                        && matches!(method.text.as_str(), "output" | "wait_with_output")
                        && body
                            .get(off + 2)
                            .is_some_and(|t| t.kind == TokKind::OpenParen)
                        && body
                            .get(off + 3)
                            .is_some_and(|t| t.kind == TokKind::CloseParen)
                    {
                        // Skip `.output().await` (async tokio::process::Command awaited, or check only blocking calls).
                        let awaited = body.get(off + 4).is_some_and(|t| t.text == ".")
                            && body.get(off + 5).is_some_and(|t| t.text == "await");
                        if awaited {
                            continue;
                        }
                        let stmt_line = find_stmt_start_line(tokens, open + 1 + off);
                        ctx.emit(
                            PerfRuleId::UnboundedSubprocess,
                            method.line,
                            Some(stmt_line.min(fn_line)),
                            format!(
                                "blocking `Command::{}()` in `{}` has no timeout guard and can hang indefinitely on a wedged child process; use a bounded timeout helper with kill-on-timeout",
                                method.text, ctx.krate.name
                            ),
                        );
                    }
                }
            }
        }
        i = close + 1;
    }
}

fn file_mentions_command(tokens: &[Token], in_test: &[bool]) -> bool {
    tokens
        .iter()
        .enumerate()
        .any(|(i, t)| !in_test[i] && t.kind == TokKind::Ident && t.text == "Command")
}

fn body_has_subprocess_timeout(body: &[Token]) -> bool {
    body.iter().any(|t| {
        if t.kind != TokKind::Ident {
            return false;
        }
        let lower = t.text.to_ascii_lowercase();
        matches!(
            t.text.as_str(),
            "timeout" | "try_wait" | "kill_on_drop" | "deadline"
        ) || lower.contains("timeout")
            || lower.contains("deadline")
    })
}

// ============================================================================
// Security Rule 4: `secret-derive-debug` (WARN, ratcheted workspace-wide)
// ============================================================================

fn check_secret_derive_debug(ctx: &mut FileCtx<'_>) {
    if crate::perf_lint::is_generated_source_path(ctx.rel_path) {
        return;
    }
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let mut i = 0usize;

    while i < tokens.len() {
        if ctx.lexed.in_test[i] || !is_outer_attr_start(tokens, i) {
            i += 1;
            continue;
        }
        let first_attr_line = tokens[i].line;
        let mut derives_debug = false;
        let mut cur = i;
        while is_outer_attr_start(tokens, cur) {
            let Some(close) = matching[cur + 1] else {
                break;
            };
            if attr_derives_debug(&tokens[cur + 2..close], tokens, matching, cur + 2) {
                derives_debug = true;
            }
            cur = close + 1;
        }
        if !derives_debug {
            i = cur.max(i + 1);
            continue;
        }
        // Skip visibility `[pub[(...)]]`
        let mut s = cur;
        if tokens.get(s).is_some_and(|t| t.text == "pub") {
            s += 1;
            if tokens.get(s).is_some_and(|t| t.kind == TokKind::OpenParen) {
                if let Some(c) = matching[s] {
                    s = c + 1;
                }
            }
        }
        if tokens.get(s).is_some_and(|t| t.text == "struct")
            && tokens.get(s + 1).is_some_and(|t| t.kind == TokKind::Ident)
        {
            let struct_name = tokens[s + 1].text.as_str();
            let mut body_idx = s + 2;
            while body_idx < tokens.len()
                && !matches!(
                    tokens[body_idx].kind,
                    TokKind::OpenBrace | TokKind::OpenParen
                )
                && tokens[body_idx].text != ";"
            {
                body_idx += 1;
            }
            if tokens
                .get(body_idx)
                .is_some_and(|t| t.kind == TokKind::OpenBrace)
            {
                if let Some(close) = matching[body_idx] {
                    for (field_name, field_line, field_ty) in
                        extract_named_fields(&tokens[body_idx + 1..close])
                    {
                        if is_secret_field_name(field_name) && !is_non_secret_scalar_type(field_ty)
                        {
                            ctx.emit(
                                PerfRuleId::SecretDeriveDebug,
                                field_line,
                                Some(first_attr_line),
                                format!(
                                    "`#[derive(Debug)] struct {struct_name}` exposes secret-bearing field `{field_name}` in Debug output; implement `fmt::Debug` manually and redact sensitive fields"
                                ),
                            );
                        }
                    }
                    i = close + 1;
                    continue;
                }
            }
        }
        i = cur.max(i + 1);
    }
}

fn attr_derives_debug(
    inner: &[Token],
    all_tokens: &[Token],
    matching: &[Option<usize>],
    inner_offset: usize,
) -> bool {
    for (rel, tok) in inner.iter().enumerate() {
        if tok.kind == TokKind::Ident
            && tok.text == "derive"
            && inner
                .get(rel + 1)
                .is_some_and(|t| t.kind == TokKind::OpenParen)
        {
            let abs_open = inner_offset + rel + 1;
            if let Some(abs_close) = matching[abs_open] {
                if all_tokens[abs_open + 1..abs_close]
                    .iter()
                    .any(|item| item.kind == TokKind::Ident && item.text == "Debug")
                {
                    return true;
                }
            }
        }
    }
    false
}

fn extract_named_fields(body: &[Token]) -> Vec<(&str, usize, &[Token])> {
    let mut out = Vec::new();
    for part in split_top_level_commas(body) {
        if part.is_empty() {
            continue;
        }
        let mut p = 0usize;
        // Skip field outer attributes `#[...]`
        while p < part.len() && part[p].text == "#" {
            if part
                .get(p + 1)
                .is_some_and(|t| t.kind == TokKind::OpenBracket)
            {
                let mut depth = 0usize;
                p += 1;
                while p < part.len() {
                    if part[p].kind == TokKind::OpenBracket {
                        depth += 1;
                    } else if part[p].kind == TokKind::CloseBracket {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            p += 1;
                            break;
                        }
                    }
                    p += 1;
                }
            } else {
                break;
            }
        }
        // Skip `pub[(...)]`
        if part.get(p).is_some_and(|t| t.text == "pub") {
            p += 1;
            if part.get(p).is_some_and(|t| t.kind == TokKind::OpenParen) {
                let mut depth = 0usize;
                while p < part.len() {
                    if part[p].kind == TokKind::OpenParen {
                        depth += 1;
                    } else if part[p].kind == TokKind::CloseParen {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            p += 1;
                            break;
                        }
                    }
                    p += 1;
                }
            }
        }
        if let (Some(ident), Some(colon)) = (part.get(p), part.get(p + 1)) {
            if ident.kind == TokKind::Ident && colon.text == ":" {
                out.push((ident.text.as_str(), ident.line, &part[p + 2..]));
            }
        }
    }
    out
}

fn is_non_secret_scalar_type(ty: &[Token]) -> bool {
    let inner = if ty.len() >= 4
        && ty[0].text == "Option"
        && ty[1].text == "<"
        && ty.last().is_some_and(|t| t.text == ">")
    {
        &ty[2..ty.len() - 1]
    } else {
        ty
    };
    if inner.len() == 1 && inner[0].kind == TokKind::Ident {
        return matches!(
            inner[0].text.as_str(),
            "bool"
                | "u8"
                | "u16"
                | "u32"
                | "u64"
                | "u128"
                | "usize"
                | "i8"
                | "i16"
                | "i32"
                | "i64"
                | "i128"
                | "isize"
                | "Duration"
                | "Instant"
                | "AtomicBool"
                | "AtomicU64"
                | "AtomicUsize"
        );
    }
    false
}

fn is_secret_field_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let lower = lower.strip_prefix("r#").unwrap_or(&lower);
    if matches!(
        lower,
        "token" | "bearer" | "secret" | "password" | "key_pem" | "private_key" | "authorization"
    ) {
        return true;
    }
    // Non-secret token/key concepts (pagination, cancellation, rate-limiting).
    if lower.contains("cancel")
        || lower.contains("shutdown")
        || lower.contains("continue")
        || lower.contains("page_token")
        || lower.contains("next_token")
        || lower.contains("resume_token")
        || lower.contains("bucket")
        || lower.contains("rate_limit")
        || lower.contains("lexer")
    {
        return false;
    }
    lower.ends_with("_token")
        || lower.ends_with("_bearer")
        || lower.ends_with("_secret")
        || lower.ends_with("_password")
        || lower.ends_with("_key_pem")
        || lower.ends_with("_private_key")
        || lower.ends_with("_authorization")
}

// ============================================================================
// Security Rule 5: `unpinned-fs-confinement` (WARN, ratcheted workspace-wide)
// ============================================================================

fn check_unpinned_fs_confinement(ctx: &mut FileCtx<'_>) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let imports_std_fs_canonicalize = detect_canonicalize_import(tokens, &ctx.lexed.in_test);
    let imports_std_fs = detect_std_fs_mod_import(tokens, &ctx.lexed.in_test);

    let mut i = 0usize;
    while i < tokens.len() {
        if ctx.lexed.in_test[i] || tokens[i].text != "fn" {
            i += 1;
            continue;
        }
        let Some((open, close)) = find_fn_body_braces(tokens, matching, i) else {
            i += 1;
            continue;
        };
        let fn_line = tokens[i].line;
        let body = &tokens[open + 1..close];
        let mut canon_line: Option<usize> = None;
        let mut has_starts_with = false;

        for (off, tok) in body.iter().enumerate() {
            if ctx.lexed.in_test[open + 1 + off] {
                continue;
            }
            if canon_line.is_none()
                && is_canonicalize_call(body, off, imports_std_fs, imports_std_fs_canonicalize)
            {
                canon_line = Some(tok.line);
            }
            if tok.text == "."
                && body.get(off + 1).is_some_and(|t| t.text == "starts_with")
                && body
                    .get(off + 2)
                    .is_some_and(|t| t.kind == TokKind::OpenParen)
            {
                has_starts_with = true;
            }
        }
        if let Some(line) = canon_line {
            if has_starts_with {
                ctx.emit(
                    PerfRuleId::UnpinnedFsConfinement,
                    line,
                    Some(fn_line),
                    "`std::fs::canonicalize` paired with `.starts_with(...)` is vulnerable to symlink TOCTOU races; confine path traversal with `openat2(RESOLVE_BENEATH)` / `rk-mount`".to_owned(),
                );
            }
        }
        i = close + 1;
    }
}

fn is_canonicalize_call(
    body: &[Token],
    off: usize,
    imports_std_fs: bool,
    imports_canonicalize: bool,
) -> bool {
    if body[off].kind != TokKind::Ident {
        return false;
    }
    // `std::fs::canonicalize(`
    if body[off].text == "std"
        && body.get(off + 1).is_some_and(|t| t.text == "::")
        && body.get(off + 2).is_some_and(|t| t.text == "fs")
        && body.get(off + 3).is_some_and(|t| t.text == "::")
        && body.get(off + 4).is_some_and(|t| t.text == "canonicalize")
        && body
            .get(off + 5)
            .is_some_and(|t| t.kind == TokKind::OpenParen)
    {
        return true;
    }
    // `fs::canonicalize(`
    if imports_std_fs
        && body[off].text == "fs"
        && body.get(off + 1).is_some_and(|t| t.text == "::")
        && body.get(off + 2).is_some_and(|t| t.text == "canonicalize")
        && body
            .get(off + 3)
            .is_some_and(|t| t.kind == TokKind::OpenParen)
        && (off == 0 || !matches!(body[off - 1].text.as_str(), "::" | "."))
    {
        return true;
    }
    // `canonicalize(` when imported from `std::fs`
    if imports_canonicalize
        && body[off].text == "canonicalize"
        && body
            .get(off + 1)
            .is_some_and(|t| t.kind == TokKind::OpenParen)
        && (off == 0 || !matches!(body[off - 1].text.as_str(), "::" | "."))
    {
        return true;
    }
    false
}

fn detect_canonicalize_import(tokens: &[Token], in_test: &[bool]) -> bool {
    let mut i = 0usize;
    while i < tokens.len() {
        if in_test[i] {
            i += 1;
            continue;
        }
        if tokens[i].kind == TokKind::Ident && tokens[i].text == "use" {
            let end = find_semi(tokens, i);
            let slice = &tokens[i + 1..end];
            let has_std_fs = slice
                .windows(3)
                .any(|w| w[0].text == "std" && w[1].text == "::" && w[2].text == "fs");
            if has_std_fs
                && slice
                    .iter()
                    .any(|t| t.kind == TokKind::Ident && t.text == "canonicalize")
            {
                return true;
            }
            i = end + 1;
            continue;
        }
        i += 1;
    }
    false
}

fn detect_std_fs_mod_import(tokens: &[Token], in_test: &[bool]) -> bool {
    let mut i = 0usize;
    while i < tokens.len() {
        if in_test[i] {
            i += 1;
            continue;
        }
        if tokens[i].kind == TokKind::Ident && tokens[i].text == "use" {
            let end = find_semi(tokens, i);
            let slice = &tokens[i + 1..end];
            if slice
                .windows(2)
                .any(|w| w[0].text == "std" && w[1].text == "::")
                && slice
                    .iter()
                    .any(|t| t.kind == TokKind::Ident && t.text == "fs")
            {
                return true;
            }
            i = end + 1;
            continue;
        }
        i += 1;
    }
    false
}

// ============================================================================
// Hardened Blind-Spot Checkers
// ============================================================================

/// Expanded durability crate list for `unfsynced-dir-rename`.
pub(crate) fn is_durability_crate_hardened(name: &str) -> bool {
    matches!(
        name,
        "rk-wal"
            | "rk-raft-store"
            | "rk-raft-store-snapshot"
            | "rk-volume-manager"
            | "rk-mvcc-cacher"
            | "rk-kubelet"
            | "rk-csi-local"
            | "rk-csi-node"
            | "rk-projected"
            | "rustkube-oci"
            | "rustkube-rt"
            | "rustkube-server-single"
            | "rustkube-server-base"
            | "rustkube"
            | "xtask"
    )
}

/// Hardened `unfsynced-dir-rename`:
/// - Covers expanded durability crates (`rustkube-rt`, `rustkube-server-single`,
///   `rustkube-server-base`, `rk-projected`, `rustkube`, plus existing storage crates).
/// - Matches both `fs::rename(...)` and `renameat(...)` (e.g. `rustix::fs::renameat`).
/// - Distinguishes file `sync_all`/`sync_data` (called BEFORE rename) from parent-dir
///   fsync (called AFTER rename or via explicit directory-sync helper like `sync_dir`,
///   `sync_parent`, `fsync_dir`, `fsync_parent`, `DurableDirs`).
pub(crate) fn check_unfsynced_dir_rename_hardened(ctx: &mut FileCtx<'_>) {
    if !is_durability_crate_hardened(&ctx.krate.name) {
        return;
    }
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let mut i = 0usize;
    while i < tokens.len() {
        if ctx.lexed.in_test[i] || tokens[i].text != "fn" {
            i += 1;
            continue;
        }
        let Some((open, close)) = find_fn_body_braces(tokens, matching, i) else {
            i += 1;
            continue;
        };
        let fn_line = tokens[i].line;
        let body = &tokens[open + 1..close];
        let mut rename_hits: Vec<(usize, usize)> = Vec::new();
        for (off, tok) in body.iter().enumerate() {
            if ctx.lexed.in_test[open + 1 + off] || tok.kind != TokKind::Ident {
                continue;
            }
            let is_fs_rename = tok.text == "fs"
                && body.get(off + 1).is_some_and(|t| t.text == "::")
                && body.get(off + 2).is_some_and(|t| t.text == "rename")
                && body
                    .get(off + 3)
                    .is_some_and(|t| t.kind == TokKind::OpenParen);
            let is_renameat = tok.text == "renameat"
                && body
                    .get(off + 1)
                    .is_some_and(|t| t.kind == TokKind::OpenParen)
                && (off == 0 || body[off - 1].text != ".");
            if is_fs_rename || is_renameat {
                rename_hits.push((off, tok.line));
            }
        }
        if !rename_hits.is_empty() {
            let has_dir_helper = body.iter().any(|t| {
                t.kind == TokKind::Ident
                    && matches!(
                        t.text.as_str(),
                        "sync_dir"
                            | "sync_dir_fd"
                            | "sync_parent"
                            | "sync_parent_dir"
                            | "sync_chain"
                            | "sync_directory"
                            | "dir_sync"
                            | "fsync_dir"
                            | "fsync_parent"
                            | "fsync_parent_dir"
                            | "DurableDirs"
                    )
            });
            for (rename_off, line) in rename_hits {
                let has_post_rename_sync = has_dir_helper
                    || body[rename_off + 1..].iter().any(|t| {
                        t.kind == TokKind::Ident
                            && matches!(
                                t.text.as_str(),
                                "sync_all" | "sync_data" | "fsync" | "fdatasync"
                            )
                    });
                if !has_post_rename_sync {
                    ctx.emit(
                        PerfRuleId::UnfsyncedDirRename,
                        line,
                        Some(fn_line),
                        "`fs::rename`/`renameat` in a durability crate without a post-rename parent-directory sync in this function can lose the renamed entry on power loss; fsync the parent directory after renaming or justify with `// PERF-ALLOW(unfsynced-dir-rename): <reason>`".to_owned(),
                    );
                }
            }
        }
        i = close + 1;
    }
}

/// Hardened `ignored-durable-write`: flags discarded `.sync_all()`, `.sync_data()`,
/// and `...fsync(...)` / `...fdatasync(...)` via `let _ =`, `let _ignored =`, or `drop(...)`.
pub(crate) fn check_discarded_sync_hardened(ctx: &mut FileCtx<'_>) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    for (i, tok) in tokens.iter().enumerate() {
        if ctx.lexed.in_test[i] || !matches!(tok.text.as_str(), "drop" | "let") {
            continue;
        }
        let (expr, terminator) = match &tokens[i..] {
            [drop_tok, open, rest @ ..] if drop_tok.text == "drop" && open.text == "(" => {
                (rest, ")")
            }
            [_, binding, eq, rest @ ..]
                if tok.text == "let"
                    && binding.kind == TokKind::Ident
                    && binding.text.starts_with('_')
                    && eq.text == "=" =>
            {
                (rest, ";")
            }
            _ => continue,
        };
        if let Some(op) = match_discarded_method_sync(expr, terminator)
            .or_else(|| match_discarded_fn_fsync(tokens, matching, i, expr, terminator))
        {
            ctx.emit(
                PerfRuleId::IgnoredDurableWrite,
                tok.line,
                None,
                format!(
                    "discarded {op} result, handle the error or document why this sync is best effort"
                ),
            );
        }
    }
}

fn match_discarded_method_sync<'a>(mut expr: &'a [Token], terminator: &str) -> Option<&'a str> {
    while let [base, dot, field, next, ..] = expr {
        if base.kind != TokKind::Ident
            || dot.text != "."
            || field.kind != TokKind::Ident
            || next.text != "."
        {
            break;
        }
        expr = &expr[2..];
    }
    let [receiver, dot, method, open, close, rest @ ..] = expr else {
        return None;
    };
    if receiver.kind != TokKind::Ident
        || dot.text != "."
        || !matches!(method.text.as_str(), "sync_all" | "sync_data")
        || open.text != "("
        || close.text != ")"
    {
        return None;
    }
    let rest = match rest {
        [dot, kw, tail @ ..] if dot.text == "." && kw.text == "await" => tail,
        _ => rest,
    };
    if rest.first().is_some_and(|t| t.text == terminator) {
        Some(method.text.as_str())
    } else {
        None
    }
}

fn match_discarded_fn_fsync<'a>(
    all_tokens: &'a [Token],
    matching: &[Option<usize>],
    start_idx: usize,
    expr: &'a [Token],
    terminator: &str,
) -> Option<&'a str> {
    // Match `[path::]* (fsync|fdatasync) ( <args> ) [terminator]`
    let expr_offset = all_tokens.len().saturating_sub(expr.len());
    let _ = start_idx;
    let mut k = 0usize;
    while k < expr.len() {
        if expr[k].kind != TokKind::Ident {
            return None;
        }
        if expr.get(k + 1).is_some_and(|t| t.text == "::") {
            k += 2;
            continue;
        }
        if matches!(expr[k].text.as_str(), "fsync" | "fdatasync")
            && expr
                .get(k + 1)
                .is_some_and(|t| t.kind == TokKind::OpenParen)
        {
            let abs_open = expr_offset + k + 1;
            let close = matching.get(abs_open).copied().flatten()?;
            let after_close = close + 1;
            if all_tokens
                .get(after_close)
                .is_some_and(|t| t.text == terminator)
            {
                return Some(expr[k].text.as_str());
            }
        }
        return None;
    }
    None
}

/// Hardened `unbounded-tls-scratch`:
/// - Detects `RefCell<Vec<...>>`, `RefCell<String>`, `RefCell<HashMap<...>>`, and `RefCell<BytesMut>`.
/// - Scopes the capacity-cap check per-block/fn rather than file-wide.
pub(crate) fn check_unbounded_tls_scratch_hardened(ctx: &mut FileCtx<'_>) {
    let tokens = &ctx.lexed.tokens;
    let matching = &ctx.lexed.matching;
    let fn_bodies = collect_fn_body_ranges(tokens, matching, &ctx.lexed.in_test);

    let mut i = 0usize;
    while i < tokens.len() {
        if ctx.lexed.in_test[i] {
            i += 1;
            continue;
        }
        if tokens[i].kind == TokKind::Ident
            && tokens[i].text == "thread_local"
            && tokens.get(i + 1).is_some_and(|t| t.text == "!")
            && tokens
                .get(i + 2)
                .is_some_and(|t| t.kind == TokKind::OpenBrace)
        {
            if let Some(close) = matching[i + 2] {
                let tls_line = tokens[i].line;
                let enclosing_fn = enclosing_fn_body(&fn_bodies, i);
                for (static_name, container_ty, refcell_line) in
                    find_refcell_scratch_statics(&tokens[i + 3..close])
                {
                    let has_cap_guard = if let Some((f_open, f_close)) = enclosing_fn {
                        slice_has_scratch_cap_guard(&tokens[f_open + 1..f_close])
                    } else {
                        let referencing_fns: Vec<(usize, usize)> = fn_bodies
                            .iter()
                            .copied()
                            .filter(|&(fo, fc)| {
                                tokens[fo + 1..fc]
                                    .iter()
                                    .any(|t| t.kind == TokKind::Ident && t.text == static_name)
                            })
                            .collect();
                        if referencing_fns.is_empty() {
                            // Unreferenced static in a snippet: require explicit shrink/capacity guard in a fn.
                            fn_bodies.iter().any(|&(fo, fc)| {
                                slice_has_explicit_shrink_or_cap_check(&tokens[fo + 1..fc])
                            })
                        } else {
                            referencing_fns
                                .iter()
                                .any(|&(fo, fc)| slice_has_scratch_cap_guard(&tokens[fo + 1..fc]))
                        }
                    };
                    if !has_cap_guard {
                        ctx.emit(
                            PerfRuleId::UnboundedTlsScratch,
                            refcell_line,
                            Some(tls_line),
                            format!(
                                "`thread_local!` `RefCell<{container_ty}>` scratch buffer `{static_name}` lacks a scoped capacity-cap/shrink guard (`shrink_to` / `64 * 1024` / `MAX_SCRATCH`)"
                            ),
                        );
                    }
                }
                i = close + 1;
                continue;
            }
        }
        i += 1;
    }
}

fn find_refcell_scratch_statics(slice: &[Token]) -> Vec<(&str, &'static str, usize)> {
    let mut out = Vec::new();
    let mut current_static: Option<&str> = None;
    for i in 0..slice.len() {
        if slice[i].kind == TokKind::Ident
            && slice[i].text == "static"
            && slice.get(i + 1).is_some_and(|t| t.kind == TokKind::Ident)
        {
            current_static = Some(slice[i + 1].text.as_str());
        }
        if slice[i].kind == TokKind::Ident && slice[i].text == "RefCell" {
            let mut j = i + 1;
            if slice.get(j).is_some_and(|t| t.text == "<") {
                j += 1;
                while slice.get(j + 1).is_some_and(|t| t.text == "::") {
                    j += 2;
                }
                let ty = match slice.get(j).map(|t| t.text.as_str()) {
                    Some("Vec") if slice.get(j + 1).is_some_and(|t| t.text == "<") => {
                        Some("Vec<...>")
                    }
                    Some("String") => Some("String"),
                    Some("HashMap") if slice.get(j + 1).is_some_and(|t| t.text == "<") => {
                        Some("HashMap<...>")
                    }
                    Some("BytesMut") => Some("BytesMut"),
                    _ => None,
                };
                if let Some(container_ty) = ty {
                    out.push((
                        current_static.unwrap_or("SCRATCH"),
                        container_ty,
                        slice[i].line,
                    ));
                }
            }
        }
    }
    out
}

fn slice_has_explicit_shrink_or_cap_check(tokens: &[Token]) -> bool {
    for (i, tok) in tokens.iter().enumerate() {
        if tok.kind == TokKind::Ident
            && (tok.text == "shrink_to"
                || tok.text == "shrink_to_fit"
                || tok.text.contains("MAX_SCRATCH"))
        {
            return true;
        }
        if tok.kind == TokKind::Ident
            && tok.text == "capacity"
            && tokens
                .get(i + 1)
                .is_some_and(|t| t.kind == TokKind::OpenParen)
            && tokens
                .get(i + 2)
                .is_some_and(|t| t.kind == TokKind::CloseParen)
            && tokens
                .get(i + 3)
                .is_some_and(|t| matches!(t.text.as_str(), ">" | ">="))
        {
            return true;
        }
    }
    false
}

fn slice_has_scratch_cap_guard(tokens: &[Token]) -> bool {
    if slice_has_explicit_shrink_or_cap_check(tokens) {
        return true;
    }
    for (i, tok) in tokens.iter().enumerate() {
        if tok.kind == TokKind::Number && matches!(tok.text.as_str(), "65536" | "65_536") {
            return true;
        }
        if tok.kind == TokKind::Number
            && tok.text == "64"
            && tokens.get(i + 1).is_some_and(|t| t.text == "*")
            && tokens.get(i + 2).is_some_and(|t| t.text == "1024")
        {
            return true;
        }
    }
    false
}

/// Extra blocking-I/O imports tracked for `blocking-io-in-async`.
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct ExtraBlockingImports {
    pub(crate) std_fs_fns: bool,
    pub(crate) std_fs_canonicalize: bool,
    pub(crate) std_fs_read: bool,
    pub(crate) std_fs_read_dir: bool,
    pub(crate) std_process_command: bool,
    pub(crate) rustix_fs_mod: bool,
    pub(crate) rustix_fs_ops: bool,
}

pub(crate) fn detect_extra_blocking_imports(
    tokens: &[Token],
    in_test: &[bool],
) -> ExtraBlockingImports {
    let mut imp = ExtraBlockingImports::default();
    let mut i = 0usize;
    while i < tokens.len() {
        if in_test[i] {
            i += 1;
            continue;
        }
        if tokens[i].kind == TokKind::Ident && tokens[i].text == "use" {
            let end = find_semi(tokens, i);
            let slice = &tokens[i + 1..end];
            let has_std_fs = slice
                .windows(3)
                .any(|w| w[0].text == "std" && w[1].text == "::" && w[2].text == "fs");
            if has_std_fs {
                for tok in slice {
                    if tok.kind != TokKind::Ident {
                        continue;
                    }
                    match tok.text.as_str() {
                        "canonicalize" => {
                            imp.std_fs_canonicalize = true;
                            imp.std_fs_fns = true;
                        }
                        "read" | "read_to_string" => {
                            imp.std_fs_read = true;
                            imp.std_fs_fns = true;
                        }
                        "read_dir" => {
                            imp.std_fs_read_dir = true;
                            imp.std_fs_fns = true;
                        }
                        _ => {}
                    }
                }
            }
            let has_std_process = slice
                .windows(3)
                .any(|w| w[0].text == "std" && w[1].text == "::" && w[2].text == "process");
            if has_std_process
                && slice
                    .iter()
                    .any(|t| t.kind == TokKind::Ident && t.text == "Command")
            {
                imp.std_process_command = true;
            }
            let has_rustix_fs = slice
                .windows(3)
                .any(|w| w[0].text == "rustix" && w[1].text == "::" && w[2].text == "fs");
            if has_rustix_fs {
                if slice.iter().any(|t| {
                    t.kind == TokKind::Ident
                        && matches!(t.text.as_str(), "fsync" | "open" | "openat" | "openat2")
                }) {
                    imp.rustix_fs_ops = true;
                }
                if slice
                    .iter()
                    .any(|t| t.kind == TokKind::Ident && t.text == "self")
                    || slice.last().is_some_and(|t| t.text == "fs")
                {
                    imp.rustix_fs_mod = true;
                }
            }
            i = end + 1;
            continue;
        }
        i += 1;
    }
    imp
}

/// Additional blocking I/O patterns inside `async fn` / `async` blocks:
/// - `std::process::Command::new(...).output()` / `.status()` (and imported `Command` when not `.await`-ed)
/// - `rustix::fs::{fsync, open, openat, openat2}`
/// - imported `canonicalize(`, `read(`, `read_dir(` from `std::fs`
pub(crate) fn match_extra_blocking_io_op(
    tokens: &[Token],
    k: usize,
    extra: ExtraBlockingImports,
) -> Option<(&'static str, usize, usize)> {
    // `rustix::fs::{fsync, open, openat, openat2}(`
    if tokens[k].kind == TokKind::Ident
        && tokens[k].text == "rustix"
        && tokens.get(k + 1).is_some_and(|t| t.text == "::")
        && tokens.get(k + 2).is_some_and(|t| t.text == "fs")
        && tokens.get(k + 3).is_some_and(|t| t.text == "::")
        && tokens
            .get(k + 4)
            .is_some_and(|t| matches!(t.text.as_str(), "fsync" | "open" | "openat" | "openat2"))
        && tokens
            .get(k + 5)
            .is_some_and(|t| t.kind == TokKind::OpenParen)
    {
        return Some(("rustix::fs::*", tokens[k].line, 6));
    }
    // `fs::{fsync, open, openat, openat2}(` when `rustix::fs` is imported
    if extra.rustix_fs_mod
        && tokens[k].kind == TokKind::Ident
        && tokens[k].text == "fs"
        && tokens.get(k + 1).is_some_and(|t| t.text == "::")
        && tokens
            .get(k + 2)
            .is_some_and(|t| matches!(t.text.as_str(), "fsync" | "open" | "openat" | "openat2"))
        && tokens
            .get(k + 3)
            .is_some_and(|t| t.kind == TokKind::OpenParen)
        && (k == 0 || !matches!(tokens[k - 1].text.as_str(), "::" | "."))
    {
        return Some(("rustix::fs::*", tokens[k].line, 4));
    }
    // Direct imported `fsync(` / `openat(` / `openat2(` from `rustix::fs`
    if extra.rustix_fs_ops
        && tokens[k].kind == TokKind::Ident
        && matches!(tokens[k].text.as_str(), "fsync" | "openat" | "openat2")
        && tokens
            .get(k + 1)
            .is_some_and(|t| t.kind == TokKind::OpenParen)
        && (k == 0 || !matches!(tokens[k - 1].text.as_str(), "::" | "."))
    {
        return Some(("rustix::fs::*", tokens[k].line, 2));
    }
    // Direct imported `canonicalize(` / `read_dir(` / `read(` from `std::fs`
    if extra.std_fs_fns
        && tokens[k].kind == TokKind::Ident
        && tokens
            .get(k + 1)
            .is_some_and(|t| t.kind == TokKind::OpenParen)
        && (k == 0 || !matches!(tokens[k - 1].text.as_str(), "::" | "." | "fn"))
    {
        if extra.std_fs_canonicalize && tokens[k].text == "canonicalize" {
            return Some(("std::fs::canonicalize", tokens[k].line, 2));
        }
        if extra.std_fs_read_dir && tokens[k].text == "read_dir" {
            return Some(("std::fs::read_dir", tokens[k].line, 2));
        }
        if extra.std_fs_read && matches!(tokens[k].text.as_str(), "read" | "read_to_string") {
            return Some(("std::fs::read", tokens[k].line, 2));
        }
    }
    // Blocking `Command::new(...).output()` / `.status()` (not followed by `.await`)
    if tokens[k].text == "."
        && tokens
            .get(k + 1)
            .is_some_and(|t| matches!(t.text.as_str(), "output" | "status"))
        && tokens
            .get(k + 2)
            .is_some_and(|t| t.kind == TokKind::OpenParen)
        && tokens
            .get(k + 3)
            .is_some_and(|t| t.kind == TokKind::CloseParen)
    {
        let awaited = tokens.get(k + 4).is_some_and(|t| t.text == ".")
            && tokens.get(k + 5).is_some_and(|t| t.text == "await");
        if !awaited && receiver_looks_like_std_command(tokens, k, extra.std_process_command) {
            let label = if tokens[k + 1].text == "output" {
                "Command::output()"
            } else {
                "Command::status()"
            };
            return Some((label, tokens[k + 1].line, 4));
        }
    }
    None
}

fn receiver_looks_like_std_command(
    tokens: &[Token],
    dot_idx: usize,
    imports_std_cmd: bool,
) -> bool {
    let start = dot_idx.saturating_sub(48);
    let window = &tokens[start..dot_idx];
    // Explicitly `std::process::Command` in the same statement/chain
    if window.windows(5).any(|w| {
        w[0].text == "std"
            && w[1].text == "::"
            && w[2].text == "process"
            && w[3].text == "::"
            && w[4].text == "Command"
    }) {
        return true;
    }
    if !imports_std_cmd {
        return false;
    }
    // Guard against `tokio::process::Command`
    if window
        .windows(3)
        .any(|w| w[0].text == "tokio" && w[1].text == "::" && w[2].text == "process")
    {
        return false;
    }
    // Check back to statement boundary for `Command::new` or `cmd.`
    let mut j = dot_idx;
    while j > start {
        j -= 1;
        if tokens[j].text == ";" || tokens[j].kind == TokKind::OpenBrace {
            break;
        }
        if tokens[j].kind == TokKind::Ident
            && (tokens[j].text == "Command"
                || matches!(tokens[j].text.as_str(), "cmd" | "command" | "child"))
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::perf_lint::{PerfLintOptions, lint_source_snippet, run_perf_lint};

    fn meta(name: &str, is_hot: bool) -> CrateMeta {
        CrateMeta {
            name: name.to_owned(),
            dir: PathBuf::from(format!("crates/{name}")),
            is_hot,
            is_shipped: true,
        }
    }

    fn has(findings: &[Finding], rule: PerfRuleId) -> bool {
        findings.iter().any(|f| f.rule == rule)
    }

    #[test]
    fn rule_unbounded_body_collect_catches_and_allows() {
        let cold = meta("rustkube-server-single", false);
        let p = Path::new("src/webhook.rs");

        let bad = "async fn f(req: Request<Incoming>) { let _ = req.into_body().collect().await; }";
        assert!(has(
            &lint_source_snippet(bad, &cold, p),
            PerfRuleId::UnboundedBodyCollect
        ));

        let good = "async fn f(req: Request<Incoming>) { let _ = Limited::new(req.into_body(), 1024).collect().await; }";
        assert!(!has(
            &lint_source_snippet(good, &cold, p),
            PerfRuleId::UnboundedBodyCollect
        ));

        let suppressed = "async fn f(req: Request<Incoming>) { // PERF-ALLOW(unbounded-body-collect): bounded upstream\n let _ = req.into_body().collect().await; }";
        assert!(!has(
            &lint_source_snippet(suppressed, &cold, p),
            PerfRuleId::UnboundedBodyCollect
        ));
    }

    #[test]
    fn rule_unbounded_accept_loop_catches_and_allows() {
        let cold = meta("rustkube", false);
        let p = Path::new("src/srv.rs");

        let bad_both = "async fn serve(l: TcpListener) { loop { let (s, _) = l.accept().await.unwrap(); spawn(s); } }";
        assert!(has(
            &lint_source_snippet(bad_both, &cold, p),
            PerfRuleId::UnboundedAcceptLoop
        ));

        let bad_no_backoff = "async fn serve(l: TcpListener, sem: Arc<Semaphore>) { loop { let _p = sem.clone().acquire_owned().await; let _ = l.accept().await; } }";
        assert!(has(
            &lint_source_snippet(bad_no_backoff, &cold, p),
            PerfRuleId::UnboundedAcceptLoop
        ));

        let bad_no_cap = "async fn serve(l: TcpListener) { loop { if l.accept().await.is_err() { sleep(Duration::from_millis(50)).await; } } }";
        assert!(has(
            &lint_source_snippet(bad_no_cap, &cold, p),
            PerfRuleId::UnboundedAcceptLoop
        ));

        let good = "async fn serve(l: TcpListener, sem: Arc<Semaphore>) { loop { let _p = sem.clone().acquire_owned().await; if l.accept().await.is_err() { sleep(Duration::from_millis(50)).await; } } }";
        assert!(!has(
            &lint_source_snippet(good, &cold, p),
            PerfRuleId::UnboundedAcceptLoop
        ));
    }

    #[test]
    fn rule_unbounded_subprocess_catches_and_allows() {
        let node = meta("rk-kubelet", false);
        let non_node = meta("rk-cel", true);
        let p = Path::new("src/exec.rs");

        let bad_output =
            "use std::process::Command; fn run() { let _ = Command::new(\"ip\").output(); }";
        assert!(has(
            &lint_source_snippet(bad_output, &node, p),
            PerfRuleId::UnboundedSubprocess
        ));

        let bad_wait = "use std::process::Command; fn run() { let c = Command::new(\"ip\").spawn().unwrap(); let _ = c.wait_with_output(); }";
        assert!(has(
            &lint_source_snippet(bad_wait, &node, p),
            PerfRuleId::UnboundedSubprocess
        ));

        // Clean: timeout helper present, or awaited async Command, or non-node crate.
        let good_timeout = "use std::process::Command; fn run() { let _ = run_with_timeout(Command::new(\"ip\").output()); }";
        assert!(!has(
            &lint_source_snippet(good_timeout, &node, p),
            PerfRuleId::UnboundedSubprocess
        ));
        let good_async = "use tokio::process::Command; async fn run() { let _ = Command::new(\"ip\").output().await; }";
        assert!(!has(
            &lint_source_snippet(good_async, &node, p),
            PerfRuleId::UnboundedSubprocess
        ));
        assert!(!has(
            &lint_source_snippet(bad_output, &non_node, p),
            PerfRuleId::UnboundedSubprocess
        ));
    }

    #[test]
    fn rule_secret_derive_debug_catches_and_allows() {
        let cold = meta("rk-authn", false);
        let p = Path::new("src/cfg.rs");

        for field in [
            "token: String",
            "bearer: String",
            "secret: Vec<u8>",
            "password: Option<String>",
            "key_pem: String",
            "private_key: Vec<u8>",
            "authorization: String",
            "bearer_token: String",
        ] {
            let src = format!("#[derive(Clone, Debug)]\npub struct Cfg {{ {field} }}");
            assert!(
                has(
                    &lint_source_snippet(&src, &cold, p),
                    PerfRuleId::SecretDeriveDebug
                ),
                "expected secret-derive-debug for `{field}`"
            );
        }

        // Clean: manual Debug (no derive(Debug)), scalar bool/u64, cancel_token, generated file.
        assert!(!has(
            &lint_source_snippet("pub struct Cfg { token: String }", &cold, p),
            PerfRuleId::SecretDeriveDebug
        ));
        assert!(!has(
            &lint_source_snippet(
                "#[derive(Debug)] pub struct Cfg { automount_sa_token: bool, fencing_token: u64, cancel_token: String }",
                &cold,
                p,
            ),
            PerfRuleId::SecretDeriveDebug
        ));
        assert!(!has(
            &lint_source_snippet(
                "#[derive(Debug)] pub struct Cfg { token: String }",
                &cold,
                Path::new("src/generated/v1.rs"),
            ),
            PerfRuleId::SecretDeriveDebug
        ));
    }

    #[test]
    fn rule_unpinned_fs_confinement_catches_and_allows() {
        let cold = meta("rustkube-rt", false);
        let p = Path::new("src/seccomp.rs");

        let bad_qual = "fn check(root: &Path, p: &Path) -> bool { let c = std::fs::canonicalize(p).unwrap(); c.starts_with(root) }";
        assert!(has(
            &lint_source_snippet(bad_qual, &cold, p),
            PerfRuleId::UnpinnedFsConfinement
        ));

        let bad_imp = "use std::fs::canonicalize; fn check(root: &Path, p: &Path) -> bool { canonicalize(p).unwrap().starts_with(root) }";
        assert!(has(
            &lint_source_snippet(bad_imp, &cold, p),
            PerfRuleId::UnpinnedFsConfinement
        ));

        let good_no_starts_with =
            "fn resolve(p: &Path) -> PathBuf { std::fs::canonicalize(p).unwrap() }";
        assert!(!has(
            &lint_source_snippet(good_no_starts_with, &cold, p),
            PerfRuleId::UnpinnedFsConfinement
        ));
    }

    #[test]
    fn hardened_blind_spots_and_perf_allow_validation() {
        let hot = meta("rk-wal", true);
        let rt = meta("rustkube-rt", false);
        let p = Path::new("src/lib.rs");

        // 1. Unknown PERF-ALLOW ID is an ERROR; valid ID and doc placeholder pass.
        assert_eq!(PerfRuleId::UnknownPerfAllowId.severity(), Severity::Error);
        assert!(has(
            &lint_source_snippet("// PERF-ALLOW(hot-loop-aloc): typo\nfn f() {}", &hot, p),
            PerfRuleId::UnknownPerfAllowId
        ));
        assert!(!has(
            &lint_source_snippet("// PERF-ALLOW(hot-loop-alloc): ok\nfn f() {}", &hot, p),
            PerfRuleId::UnknownPerfAllowId
        ));
        assert!(!has(
            &lint_source_snippet(
                "/// Use `// PERF-ALLOW(<id>): <reason>`\nfn f() {}",
                &hot,
                p
            ),
            PerfRuleId::UnknownPerfAllowId
        ));

        // 2. unfsynced-dir-rename: covers rustkube-rt, matches renameat, rejects pre-rename-only file sync_all.
        let pre_sync_only = "fn commit(f: &File, d: &OwnedFd) { f.sync_all().unwrap(); rustix::fs::renameat(d, \"a\", d, \"b\").unwrap(); }";
        assert!(has(
            &lint_source_snippet(pre_sync_only, &rt, p),
            PerfRuleId::UnfsyncedDirRename
        ));
        let post_sync = "fn commit(f: &File, d: &OwnedFd) { f.sync_all().unwrap(); rustix::fs::renameat(d, \"a\", d, \"b\").unwrap(); rustix::fs::fsync(d).unwrap(); }";
        assert!(!has(
            &lint_source_snippet(post_sync, &rt, p),
            PerfRuleId::UnfsyncedDirRename
        ));

        // 3. ignored-durable-write catches let _ = ...fsync(...) and let _ignored = ...fsync(...).
        assert!(has(
            &lint_source_snippet(
                "fn f(d: &OwnedFd) { let _ = rustix::fs::fsync(d); }",
                &rt,
                p
            ),
            PerfRuleId::IgnoredDurableWrite
        ));
        assert!(has(
            &lint_source_snippet(
                "fn f(d: &OwnedFd) { let _ignored = rustix::fs::fsync(d); }",
                &rt,
                p
            ),
            PerfRuleId::IgnoredDurableWrite
        ));

        // 4. blocking-io-in-async: Command::output, rustix::fs::openat2, imported read_dir/canonicalize.
        for src in [
            "async fn f() { let _ = std::process::Command::new(\"ls\").output(); }",
            "use std::process::Command; async fn f() { let _ = Command::new(\"ls\").status(); }",
            "async fn f(d: &OwnedFd) { let _ = rustix::fs::fsync(d); }",
            "async fn f(d: &OwnedFd) { let _ = rustix::fs::openat2(d, \"x\", Default::default()); }",
            "use std::fs::read_dir; async fn f() { let _ = read_dir(\"/tmp\"); }",
            "use std::fs::canonicalize; async fn f() { let _ = canonicalize(\"/tmp\"); }",
        ] {
            assert!(
                has(
                    &lint_source_snippet(src, &rt, p),
                    PerfRuleId::BlockingIoInAsync
                ),
                "expected blocking-io-in-async for `{src}`"
            );
        }

        // 5. unbounded-tls-scratch: RefCell<String | HashMap | BytesMut> + scoped cap check.
        for ty in ["String", "HashMap<u64, u64>", "BytesMut"] {
            let src = format!(
                "thread_local! {{ static S: RefCell<{ty}> = RefCell::new(Default::default()); }}\n\
                 fn use_s() {{ S.with(|s| {{ let _ = s.borrow_mut(); }}); }}\n\
                 fn unrelated() {{ let cap = 64 * 1024; let _ = cap; }}"
            );
            assert!(
                has(
                    &lint_source_snippet(&src, &rt, p),
                    PerfRuleId::UnboundedTlsScratch
                ),
                "expected unbounded-tls-scratch for RefCell<{ty}> even with unrelated 64*1024"
            );
        }

        // 6. hot-loop-alloc: vec![], Vec::with_capacity, String::from, Box::new, .collect::<Vec<_>>().
        for expr in [
            "let _ = vec![1, 2];",
            "let _ = Vec::<u8>::with_capacity(16);",
            "let _ = String::from(\"x\");",
            "let _ = Box::new(1u64);",
            "let _: Vec<u8> = [1u8].into_iter().collect::<Vec<u8>>();",
        ] {
            let src = format!("fn f() {{ for _ in 0..4 {{ {expr} }} }}");
            assert!(
                has(
                    &lint_source_snippet(&src, &hot, p),
                    PerfRuleId::HotLoopAlloc
                ),
                "expected hot-loop-alloc for `{expr}`"
            );
        }

        // 7. missing-size-assert ignores size_of inside #[cfg(test)].
        let test_only_size = "struct HotRow { a: u64 }\n#[cfg(test)] mod t { #[test] fn sz() { assert!(size_of::<super::HotRow>() == 8); } }";
        assert!(has(
            &lint_source_snippet(test_only_size, &hot, p),
            PerfRuleId::MissingSizeAssert
        ));

        // 8. cold_warn_ratchet blocks regressions in shipped non-hot crates.
        let crates = vec![meta("rk-cold", false)];
        let hot_set = BTreeSet::new();
        let findings = vec![Finding {
            rule: PerfRuleId::UnboundedBodyCollect,
            severity: Severity::Warn,
            crate_name: "rk-cold".to_owned(),
            file: PathBuf::from("src/lib.rs"),
            line: 10,
            message: String::new(),
        }];
        let (v, _) = apply_cold_warn_ratchet(&findings, &crates, &hot_set, &[]);
        assert_eq!(v.len(), 1, "{v:?}");
        let (v_ok, _) = apply_cold_warn_ratchet(
            &findings,
            &crates,
            &hot_set,
            &[("rk-cold", "unbounded-body-collect", 1)],
        );
        assert!(v_ok.is_empty(), "{v_ok:?}");
    }

    #[test]
    fn cfg_test_submodule_resolution_skips_parent_stem_mod_rs() {
        let dir =
            std::env::temp_dir().join(format!("rk-perf-lint-submod-test-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        fs::create_dir_all(dir.join("crates/rk-demo/src/foo")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/rk-demo\"]\n",
        )
        .unwrap();
        fs::write(
            dir.join("crates/rk-demo/Cargo.toml"),
            "[package]\nname = \"rk-demo\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(dir.join("crates/rk-demo/src/lib.rs"), "mod foo;\n").unwrap();
        fs::write(
            dir.join("crates/rk-demo/src/foo.rs"),
            "#[cfg(test)]\nmod server_tests;\n",
        )
        .unwrap();
        // Put a blocking ERROR (`vec-front-shift`) inside `foo/server_tests.rs` — must be skipped!
        fs::write(
            dir.join("crates/rk-demo/src/foo/server_tests.rs"),
            "fn helper(v: &mut Vec<u8>) { v.remove(0); }\n",
        )
        .unwrap();

        let rep = run_perf_lint(&PerfLintOptions {
            root: dir.clone(),
            ratchet: false,
            ..PerfLintOptions::default()
        })
        .expect("run_perf_lint");
        drop(fs::remove_dir_all(&dir));
        assert_eq!(
            rep.error_count(),
            0,
            "test submodule should be skipped: {:?}",
            rep.findings
        );
    }
}
