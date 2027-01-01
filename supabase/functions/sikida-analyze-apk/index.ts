import { createClient } from "npm:@supabase/supabase-js@2";

const MAX_APK_BYTES = 50 * 1024 * 1024;
const BACKEND_TIMEOUT_MS = 120_000;

function json(body: unknown, status = 200, headers: HeadersInit = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...headers },
  });
}

Deno.serve(async (request: Request) => {
  const origin = request.headers.get("origin");
  const allowedOrigin = Deno.env.get("SIKIDA_ALLOWED_ORIGIN") ?? "";

  if (origin && (!allowedOrigin || origin !== allowedOrigin)) {
    return json({ error: "Origin not allowed." }, 403);
  }

  const corsHeaders: Record<string, string> = {
    "access-control-allow-headers": "authorization, content-type, apikey, x-client-info",
    "access-control-allow-methods": "POST, OPTIONS",
    "vary": "Origin",
  };
  if (origin && allowedOrigin && origin === allowedOrigin) {
    corsHeaders["access-control-allow-origin"] = origin;
  }

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders });
  }
  if (request.method !== "POST") {
    return json({ error: "Method not allowed." }, 405, corsHeaders);
  }

  const authorization = request.headers.get("authorization") ?? "";
  if (!authorization.startsWith("Bearer ")) {
    return json({ error: "A signed-in user session is required." }, 401, corsHeaders);
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  const backendUrl = Deno.env.get("SIKIDA_BACKEND_URL");
  const backendToken = Deno.env.get("SIKIDA_BACKEND_TOKEN");

  if (!supabaseUrl || !anonKey || !backendUrl || !backendToken) {
    return json({ error: "Analysis gateway is not configured." }, 503, corsHeaders);
  }

  let parsedBackendUrl: URL;
  try {
    parsedBackendUrl = new URL(backendUrl);
  } catch {
    return json({ error: "Analysis gateway configuration is invalid." }, 503, corsHeaders);
  }
  if (parsedBackendUrl.protocol !== "https:") {
    return json({ error: "Analysis backend must use HTTPS." }, 503, corsHeaders);
  }

  const supabase = createClient(supabaseUrl, anonKey, {
    global: { headers: { Authorization: authorization } },
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const { data: { user }, error: authError } = await supabase.auth.getUser();
  if (authError || !user) {
    return json({ error: "The user session is invalid or expired." }, 401, corsHeaders);
  }

  const declaredLength = Number(request.headers.get("content-length") ?? "0");
  if (declaredLength > MAX_APK_BYTES + 1024 * 1024) {
    return json({ error: "APK exceeds the 50 MiB upload limit." }, 413, corsHeaders);
  }

  let incoming: FormData;
  try {
    incoming = await request.formData();
  } catch {
    return json({ error: "A valid multipart APK upload is required." }, 400, corsHeaders);
  }

  const candidate = incoming.get("file");
  if (!(candidate instanceof File)) {
    return json({ error: "Missing APK file field named 'file'." }, 400, corsHeaders);
  }
  if (candidate.size <= 0 || candidate.size > MAX_APK_BYTES) {
    return json({ error: "APK must be between 1 byte and 50 MiB." }, 413, corsHeaders);
  }
  const safeName = candidate.name.replaceAll("\\", "/").split("/").pop() ?? "";
  if (!safeName.toLowerCase().endsWith(".apk")) {
    return json({ error: "Only .apk files are accepted." }, 415, corsHeaders);
  }

  const outbound = new FormData();
  outbound.set("file", candidate, safeName.slice(0, 128));

  try {
    const response = await fetch(new URL("/v1/analyze/apk", parsedBackendUrl), {
      method: "POST",
      headers: { authorization: `Bearer ${backendToken}` },
      body: outbound,
      signal: AbortSignal.timeout(BACKEND_TIMEOUT_MS),
    });

    if (!response.ok) {
      const status = response.status === 413 ? 413
        : response.status === 415 ? 415
        : response.status === 422 ? 422
        : response.status === 429 ? 429
        : response.status === 504 ? 504
        : response.status >= 500 ? 502 : 400;
      return json({ error: status === 502
        ? "The analysis service is temporarily unavailable."
        : "The analysis service rejected or could not complete this request." }, status, corsHeaders);
    }

    const result = await response.json();
    return json(result, 200, corsHeaders);
  } catch (error) {
    const timedOut = error instanceof DOMException && error.name === "TimeoutError";
    return json({
      error: timedOut
        ? "APK analysis timed out. Try again later."
        : "The analysis service could not be reached.",
    }, timedOut ? 504 : 502, corsHeaders);
  }
});
