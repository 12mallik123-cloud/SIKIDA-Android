# SIKIDA authenticated analysis gateway

The Supabase Edge Function at `supabase/functions/sikida-analyze-apk/index.ts` is the only intended client-facing route to the private Androguard API.

## Security boundary

1. Supabase verifies the caller's JWT at the Edge Function gateway (`verify_jwt = true`).
2. The function calls `auth.getUser()` to validate the signed-in user session.
3. The Android app sends its Supabase user access token, never the Androguard service token.
4. The Edge Function reads `SIKIDA_BACKEND_TOKEN` from server-side function secrets and forwards the APK to the backend over HTTPS.
5. The backend remains private and must not be exposed directly to Android clients.
6. APK contents and authorization headers must not be logged.

## Required server-side secrets

Configure these in the SIKIDA Supabase project's Edge Function secrets:

- `SIKIDA_BACKEND_URL`: base URL of the deployed Androguard API; must be HTTPS.
- `SIKIDA_BACKEND_TOKEN`: high-entropy bearer token matching the backend's `SIKIDA_API_TOKEN`.
- `SIKIDA_ALLOWED_ORIGIN`: exact HTTPS origin of the web UI, if a browser UI will call this function. For native Android-only use, leave unset; requests without an Origin header are accepted.

Supabase provides `SUPABASE_URL` and `SUPABASE_ANON_KEY` to Edge Functions.

## Deploy

From a trusted development environment with the Supabase CLI linked to the correct project:

```bash
supabase functions deploy sikida-analyze-apk --project-ref YOUR_PROJECT_REF
supabase secrets set SIKIDA_BACKEND_URL=https://YOUR_BACKEND_HOST SIKIDA_BACKEND_TOKEN=YOUR_LONG_RANDOM_TOKEN
```

Set `SIKIDA_ALLOWED_ORIGIN` separately when a browser client is used. Do not commit secret values or put the backend token in an APK, GitHub source, or Lovable frontend environment.

## Client request

Send a multipart POST to:

`https://YOUR_PROJECT_REF.supabase.co/functions/v1/sikida-analyze-apk`

Headers:
- `Authorization: Bearer <signed-in Supabase user access token>`
- `apikey: <Supabase publishable/anon key>`

Multipart field: `file` containing an APK no larger than 50 MiB.

## Deployment gates

- Deploy the Androguard service to a trusted HTTPS host first.
- Restrict backend network ingress so only the Edge Function's trusted egress can reach it, where the hosting provider supports this.
- Configure a strong random backend token in both server environments.
- Confirm the Edge Function is deployed to the intended SIKIDA Supabase project.
- Run an authenticated test using a dedicated test account and a benign APK.
- Confirm unauthenticated requests return 401 and that no file bytes or secrets appear in logs.

The function intentionally does not claim malware detection. Its output is Androguard static metadata with `verdict: not_assessed`.
