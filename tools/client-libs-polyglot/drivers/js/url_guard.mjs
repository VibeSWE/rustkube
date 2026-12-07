// Same-origin validation for serverRelativeURL values returned by /openapi/v3.
// Zero third-party dependencies so unit tests can import and test it directly.

function effectivePort(u) {
  if (u.port) return Number(u.port);
  return u.protocol === 'https:' ? 443 : 80;
}

export function validateServerRelativeUrl(baseServer, rel) {
  if (typeof rel !== 'string' || rel.length === 0) {
    throw new Error('serverRelativeURL is empty');
  }
  if (/[\x00-\x20\x7f\\]/.test(rel)) {
    throw new Error(`serverRelativeURL contains illegal characters: ${JSON.stringify(rel)}`);
  }
  if (!rel.startsWith('/') || rel.startsWith('//')) {
    throw new Error(`serverRelativeURL must start with single '/': ${JSON.stringify(rel)}`);
  }
  const pathPart = rel.split('?', 1)[0];
  if (pathPart.includes('://') || rel.includes('#')) {
    throw new Error(`serverRelativeURL must not set scheme or fragment: ${JSON.stringify(rel)}`);
  }
  const cleanBase = String(baseServer || '').replace(/\/+$/, '');
  let base;
  try {
    base = new URL(cleanBase);
  } catch {
    throw new Error(`invalid base server URL: ${JSON.stringify(baseServer)}`);
  }
  if (base.protocol !== 'https:' && base.protocol !== 'http:') {
    throw new Error(`unsupported base server scheme: ${base.protocol}`);
  }
  const originResolved = new URL(rel, base.origin);
  const concatResolved = new URL(cleanBase + rel);
  for (const resolved of [originResolved, concatResolved]) {
    if (
      resolved.protocol !== base.protocol ||
      resolved.hostname.toLowerCase() !== base.hostname.toLowerCase() ||
      effectivePort(resolved) !== effectivePort(base) ||
      resolved.username !== '' ||
      resolved.password !== '' ||
      resolved.hash !== ''
    ) {
      throw new Error(
        `serverRelativeURL ${JSON.stringify(rel)} resolved to different origin ${resolved.origin} (expected ${base.origin})`
      );
    }
  }
  return concatResolved;
}
