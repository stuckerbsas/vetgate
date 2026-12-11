// FIXTURE-RULES: PAID_API_UNBOUNDED
// r1 pagos: the word in a comment or a string is not a cache (the file-wide gate reads code only).
import OpenAI from 'openai';

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

// TODO: put a cache in front of this before launch
export async function describeAll(items: { body: string }[]) {
  const out: string[] = [];
  for (const it of items) {
    const c = await openai.chat.completions.create({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: it.body }] }); // EXPECT: PAID_API_UNBOUNDED
    out.push(c.choices[0]?.message?.content ?? '');
  }
  return { out, headers: { 'Cache-Control': 'no-cache' } };
}
