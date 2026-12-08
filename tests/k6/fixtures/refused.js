// One request to BASE_URL, which the load-test.yml dogfood job points at a
// closed local port: its runner cannot reach a real target. The refused
// request still fills every output (p95 0.0, error rate 100.0, 1 request);
// the iterations threshold keeps a gate that passes.
import http from 'k6/http';

export const options = {
  iterations: 1,
  thresholds: {
    iterations: ['count>0'],
  },
};

export default function () {
  http.get(`${__ENV.BASE_URL}/`);
}
