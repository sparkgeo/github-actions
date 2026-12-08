// A delayed transition: the path to `done` needs xstate.after.*, which only the
// actor's clock raises, so the runner skips that path instead of failing it.
import { createMachine } from "xstate";

export const timerMachine = createMachine({
  id: "timer",
  initial: "waiting",
  states: {
    waiting: { after: { 100: "done" }, on: { CANCEL: "cancelled" } },
    cancelled: { type: "final" },
    done: { type: "final" },
  },
});
