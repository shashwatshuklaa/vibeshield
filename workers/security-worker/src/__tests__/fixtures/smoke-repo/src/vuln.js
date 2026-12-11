export function evaluateInput(req) {
  return eval(req.body.code);
}
