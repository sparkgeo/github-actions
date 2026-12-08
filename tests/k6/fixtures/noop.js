// No HTTP requests: used by the load-test.yml dogfood job, whose runner
// cannot reach a local target. The iterations threshold keeps a gate.
import { sleep } from 'k6';

export const options = {
  thresholds: {
    iterations: ['count>0'],
  },
};

export default function () {
  sleep(0.1);
}
