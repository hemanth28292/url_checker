// Layer 2: Network & Infrastructure — SSL/TLS + DNS/GeoIP

import https from "https";
import tls from "tls";

export interface SslInfo {
  valid: boolean;
  status: string;
  issuer: string | null;
  subject: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  error: string | null;
}

export interface DnsInfo {
  resolved: boolean;
  status: string;
  ipAddress: string | null;
  country: string | null;
  org: string | null;
  city: string | null;
  isp: string | null;
  error: string | null;
}

function isPrivateIp(ip: string): boolean {
  const privateRanges = [
    /^127\./,
    /^10\./,
    /^192\.168\./,
    /^172\.(1[6-9]|2\d|3[01])\./,
    /^::1$/,
    /^fc00:/i,
    /^fe80:/i,
    /^0\.0\.0\.0$/,
    /^localhost$/i,
  ];
  return privateRanges.some((r) => r.test(ip));
}

export async function checkSsl(hostname: string): Promise<SslInfo> {
  return new Promise((resolve) => {
    const timeout = setTimeout(() => {
      resolve({
        valid: false,
        status: "Timeout — SSL handshake did not complete in time",
        issuer: null, subject: null, validFrom: null, validTo: null,
        daysRemaining: null, error: "Connection timed out",
      });
    }, 8000);

    try {
      const socket = tls.connect(
        { host: hostname, port: 443, servername: hostname, rejectUnauthorized: false },
        () => {
          clearTimeout(timeout);
          const cert = socket.getPeerCertificate(true);
          socket.destroy();

          if (!cert || !cert.subject) {
            resolve({ valid: false, status: "No certificate returned", issuer: null, subject: null, validFrom: null, validTo: null, daysRemaining: null, error: null });
            return;
          }

          const now = Date.now();
          const validFrom = cert.valid_from ? new Date(cert.valid_from).toISOString() : null;
          const validTo = cert.valid_to ? new Date(cert.valid_to).toISOString() : null;
          const expiry = validTo ? new Date(validTo).getTime() : null;
          const daysRemaining = expiry ? Math.floor((expiry - now) / 86400000) : null;
          const expired = daysRemaining !== null && daysRemaining < 0;
          const soonExpiring = daysRemaining !== null && daysRemaining >= 0 && daysRemaining < 30;

          const issuerObj = cert.issuer as Record<string, string> | undefined;
          const subjectObj = cert.subject as Record<string, string> | undefined;
          const issuer = issuerObj ? (issuerObj.O || issuerObj.CN || JSON.stringify(issuerObj)) : null;
          const subject = subjectObj ? (subjectObj.CN || JSON.stringify(subjectObj)) : null;

          let status = "Valid";
          let valid = true;
          if (expired) { status = "Expired certificate"; valid = false; }
          else if (soonExpiring) { status = `Expiring soon (${daysRemaining} days)`; }
          else if (daysRemaining !== null) { status = `Valid (${daysRemaining} days remaining)`; }

          resolve({ valid, status, issuer, subject, validFrom, validTo, daysRemaining, error: null });
        }
      );

      socket.on("error", (err) => {
        clearTimeout(timeout);
        resolve({ valid: false, status: "SSL connection failed", issuer: null, subject: null, validFrom: null, validTo: null, daysRemaining: null, error: err.message });
      });
    } catch (err) {
      clearTimeout(timeout);
      const msg = err instanceof Error ? err.message : String(err);
      resolve({ valid: false, status: "SSL check failed", issuer: null, subject: null, validFrom: null, validTo: null, daysRemaining: null, error: msg });
    }
  });
}

export async function checkDns(hostname: string): Promise<DnsInfo> {
  try {
    // Use ip-api.com free tier for DNS + GeoIP in one shot
    const ipApiUrl = `http://ip-api.com/json/${encodeURIComponent(hostname)}?fields=status,message,country,city,org,isp,query`;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);

    const res = await fetch(ipApiUrl, { signal: controller.signal });
    clearTimeout(timer);

    if (!res.ok) {
      return { resolved: false, status: "DNS lookup failed", ipAddress: null, country: null, org: null, city: null, isp: null, error: `HTTP ${res.status}` };
    }

    const data = await res.json() as {
      status: string; message?: string; query?: string;
      country?: string; city?: string; org?: string; isp?: string;
    };

    if (data.status !== "success") {
      return { resolved: false, status: data.message || "DNS resolution failed", ipAddress: null, country: null, org: null, city: null, isp: null, error: data.message || null };
    }

    const ip = data.query || null;

    if (ip && isPrivateIp(ip)) {
      return { resolved: false, status: "Blocked — resolves to private/internal IP", ipAddress: ip, country: null, org: null, city: null, isp: null, error: "SSRF protection triggered" };
    }

    return {
      resolved: true,
      status: `Resolved to ${ip}`,
      ipAddress: ip,
      country: data.country || null,
      org: data.org || null,
      city: data.city || null,
      isp: data.isp || null,
      error: null,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { resolved: false, status: "DNS lookup failed", ipAddress: null, country: null, org: null, city: null, isp: null, error: msg };
  }
}
