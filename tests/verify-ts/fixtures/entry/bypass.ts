// Entry-point fixture: calls named parse that validate nothing stay unvalidated.
import { z } from "zod";

const Body = z.object({ name: z.string() });
const identity = { parse: (x: unknown) => x };
const other = { parse: (s: string) => s.length };

// an identity `parse` method is not a schema parser
export function identityParse(body: unknown): unknown {
  return identity.parse(body);
}

// an unrelated object method that happens to be called parse
export function unrelatedMethod(body: unknown): number {
  return other.parse(String(body));
}

// a schema parse on a value that is not the input
export function differentValue(body: unknown): unknown {
  Body.parse({ name: "fixed" });
  return body;
}

// a schema parse nested in a callback that may never run
export function nestedCallback(body: unknown): number {
  const run = () => Body.parse(body);
  return [run].length;
}

// a safeParse whose result is dropped rejects nothing
export function droppedSafeParse(body: unknown): unknown {
  Body.safeParse(body);
  return body;
}

// a local derived from the input, then parsed: validated
export function derived(req: any): string {
  const raw = req.body;
  return Body.parse(raw).name;
}

// parse as an assertion (it throws): validated
export function assertStyle(body: unknown): unknown {
  Body.parse(body);
  return body;
}
