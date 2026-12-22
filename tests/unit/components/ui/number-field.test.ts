import { describe, it, expect } from "vitest";
import { parseNumberInput } from "@/components/ui/number-field";

describe("parseNumberInput", () => {
  it("reads a comma decimal in comma locales", () => {
    expect(parseNumberInput("2,5", "de-DE")).toBe(2.5);
    expect(parseNumberInput("2,5", "fr-FR")).toBe(2.5);
  });

  it("keeps the displayed dot decimal readable in comma locales", () => {
    expect(parseNumberInput("2.5", "de-DE")).toBe(2.5);
  });

  it("drops locale grouping", () => {
    expect(parseNumberInput("10,000", "en-US")).toBe(10000);
    expect(parseNumberInput("10 000", "fr-FR")).toBe(10000);
    expect(parseNumberInput("10'000", "de-CH")).toBe(10000);
  });

  it("rejects text without digits", () => {
    expect(parseNumberInput("-", "en-US")).toBeNaN();
    expect(parseNumberInput(",", "en-US")).toBeNaN();
    expect(parseNumberInput(",", "de-DE")).toBeNaN();
  });
});
