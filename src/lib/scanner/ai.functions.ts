import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import type { AiAnalysis } from "./types";

const inputSchema = z.object({
  target: z.string().max(500),
  mode: z.enum(["demo", "zap"]),
  findings: z
    .array(
      z.object({
        id: z.string(),
        title: z.string().max(300),
        category: z.string().max(100),
        severity: z.string(),
        riskScore: z.number(),
        confidence: z.string(),
        instanceCount: z.number(),
        sensitiveEndpoints: z.array(z.string().max(300)).max(5),
        factors: z.object({ severity: z.number(), exploitability: z.number(), exposure: z.number() }),
      }),
    )
    .max(60),
});

const MODEL = "openai/gpt-6-astra" as const;

/**
 * AI-based prioritisation. Sends only finding metadata (never raw responses) to the Lovable AI
 * Gateway and returns a ranked remediation plan. The caller falls back to the rule-based
 * prioritiser if this throws.
 */
export const prioritizeFindings = createServerFn({ method: "POST" })
  .inputValidator((d) => inputSchema.parse(d))
  .handler(async ({ data }): Promise<AiAnalysis> => {
    const { generateResponse } = await import("@lovable.dev/ai-gateway");
    if (data.findings.length === 0) {
      return {
        source: "ai",
        model: MODEL,
        generatedAt: new Date().toISOString(),
        summary: "No vulnerabilities were found.",
        priorities: [],
      };
    }
    const response = await generateResponse({
      model: MODEL,
      instructions:
        "You are a senior application security engineer. Prioritise web vulnerability scan findings for a development team. " +
        "Rank by real-world risk: combine impact, ease of exploitation and exposure. Be concise, concrete and never invent findings. " +
        "Only reference finding ids you were given. Return JSON only.",
      input: [
        {
          role: "user",
          content: `Target: ${data.target}\nScan type: ${data.mode === "demo" ? "DEMO (sample data)" : "OWASP ZAP"}\nFindings (JSON):\n${JSON.stringify(data.findings)}\n\nReturn the top priorities (max 8), most urgent first, plus a 2-3 sentence executive summary.`,
        },
      ],
      text: {
        format: {
          type: "json_schema",
          name: "prioritisation",
          strict: true,
          schema: {
            type: "object",
            additionalProperties: false,
            required: ["summary", "priorities"],
            properties: {
              summary: { type: "string" },
              priorities: {
                type: "array",
                items: {
                  type: "object",
                  additionalProperties: false,
                  required: ["findingId", "rationale", "action", "effort"],
                  properties: {
                    findingId: { type: "string" },
                    rationale: { type: "string" },
                    action: { type: "string" },
                    effort: { type: "string", enum: ["Low", "Medium", "High"] },
                  },
                },
              },
            },
          },
        },
      },
    });

    const text = extractText(response);
    const parsed = z
      .object({
        summary: z.string(),
        priorities: z.array(
          z.object({
            findingId: z.string(),
            rationale: z.string(),
            action: z.string(),
            effort: z.enum(["Low", "Medium", "High"]),
          }),
        ),
      })
      .parse(JSON.parse(text));
    const valid = new Set(data.findings.map((f) => f.id));
    return {
      source: "ai",
      model: MODEL,
      generatedAt: new Date().toISOString(),
      summary: parsed.summary,
      priorities: parsed.priorities
        .filter((p) => valid.has(p.findingId))
        .map((p, i) => ({ ...p, rank: i + 1 })),
    };
  });

function extractText(response: unknown): string {
  const r = response as {
    output_text?: string;
    output?: { type: string; content?: { type: string; text?: string }[] }[];
  };
  if (typeof r.output_text === "string" && r.output_text) return r.output_text;
  for (const item of r.output ?? []) {
    if (item.type !== "message") continue;
    for (const c of item.content ?? []) if (c.type === "output_text" && c.text) return c.text;
  }
  throw new Error("AI returned no text");
}
