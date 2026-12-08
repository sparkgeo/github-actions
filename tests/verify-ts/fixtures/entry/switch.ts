// ESLint fixture: a switch over a union that misses one member.
type Shape = "point" | "line" | "polygon";

export function dims(s: Shape): number {
  switch (s) {
    case "point":
      return 0;
    case "line":
      return 1;
  }
  return -1;
}
