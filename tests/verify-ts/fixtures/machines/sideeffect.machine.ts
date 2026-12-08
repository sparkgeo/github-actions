// Fails at import (a module-level side effect): recorded with its error while
// the other modules' machines still run.
import { createMachine } from "xstate";

throw new Error("import-time side effect");

export const neverMachine = createMachine({ id: "never", initial: "a", states: { a: {} } });
