export default function handler(_request, response) {
  const url = process.env.SUPABASE_URL;
  const anonKey = process.env.SUPABASE_ANON_KEY;
  response.setHeader('Cache-Control', 'no-store, max-age=0');
  response.setHeader('Content-Type', 'application/json; charset=utf-8');
  response.setHeader('X-Content-Type-Options', 'nosniff');
  if (!url || !anonKey) {
    response.status(503).json({ error: 'Supabase public configuration is missing.' });
    return;
  }
  response.status(200).json({ url, anonKey });
}
