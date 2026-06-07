import { describe, it, expect } from "vitest";
import { sanitizeCursorToken } from "../../src/lib/oauth/services/cursor.js";
import { buildCursorHeaders } from "../../open-sse/utils/cursorChecksum.js";

const VALID_TOKEN =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhdXRoMHx1c2VyXzAxSlEzU0sxOFlURDFEUkZQMDQ1TTA5UEFGIiwidGltZSI6IjE3ODA2Njk3ODUiLCJyYW5kb21uZXNzIjoiYjE0YzQzNDktYTllMC00M2ExIiwiZXhwIjoxNzg1ODUzNzg1LCJpc3MiOiJodHRwczovL2F1dGhlbnRpY2F0aW9uLmN1cnNvci5zaCIsInNjb3BlIjoib3BlbmlkIHByb2ZpbGUgZW1haWwgb2ZmbGluZV9hY2Nlc3MiLCJhdWQiOiJodHRwczovL2N1cnNvci5jb20iLCJ0eXBlIjoic2Vzc2lvbiJ9.kAtafJOVUHZAjQMhQyFmSVOs2E74Gb3MynpQFsOKkZo";

describe("sanitizeCursorToken", () => {
  it("returns token unchanged when already clean", () => {
    expect(sanitizeCursorToken(VALID_TOKEN)).toBe(VALID_TOKEN);
  });

  it("removes embedded newlines and spaces from wrapped terminal output", () => {
    const wrapped =
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhdXRoMHx1c2VyXzAxSlEzU0sxOFlURDFEUkZQMDQ1TTA5UEFGIiwidGltZSI6IjE3ODA2Njk3ODUiLCJyYW5kb21uZXN\n  zIjoiYjE0YzQzNDktYTllMC00M2ExIiwiZXhwIjoxNzg1ODUzNzg1LCJpc3MiOiJodHRwczovL2F1dGhlbnRpY2F0aW9uLmN1cnNvci5zaCIsInNjb3BlIjoib3BlbmlkIHByb2ZpbGU\n  gZW1haWwgb2ZmbGluZV9hY2Nlc3MiLCJhdWQiOiJodHRwczovL2N1cnNvci5jb20iLCJ0eXBlIjoic2Vzc2lvbiJ9.kAtafJOVUHZAjQMhQyFmSVOs2E74Gb3MynpQFsOKkZo";
    expect(sanitizeCursorToken(wrapped)).toBe(VALID_TOKEN);
  });

  it("unwraps JSON-quoted token strings", () => {
    expect(sanitizeCursorToken(JSON.stringify(VALID_TOKEN))).toBe(VALID_TOKEN);
  });
});

describe("buildCursorHeaders", () => {
  it("strips whitespace from corrupted access tokens before signing", () => {
    const wrapped =
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhdXRoMHx1c2VyXzAxSlEzU0sxOFlURDFEUkZQMDQ1TTA5UEFGIiwidGltZSI6IjE3ODA2Njk3ODUiLCJyYW5kb21uZXN\n  zIjoiYjE0YzQzNDktYTllMC00M2ExIiwiZXhwIjoxNzg1ODUzNzg1LCJpc3MiOiJodHRwczovL2F1dGhlbnRpY2F0aW9uLmN1cnNvci5zaCIsInNjb3BlIjoib3BlbmlkIHByb2ZpbGU\n  gZW1haWwgb2ZmbGluZV9hY2Nlc3MiLCJhdWQiOiJodHRwczovL2N1cnNvci5jb20iLCJ0eXBlIjoic2Vzc2lvbiJ9.kAtafJOVUHZAjQMhQyFmSVOs2E74Gb3MynpQFsOKkZo";
    const headers = buildCursorHeaders(wrapped, "machine-id-test", false);
    expect(headers.authorization).toBe(`Bearer ${VALID_TOKEN}`);
    expect(headers.authorization.slice(7)).not.toMatch(/\s/);
  });
});
