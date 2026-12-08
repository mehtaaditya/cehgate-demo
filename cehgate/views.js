// Newer workflow runs take precedence over arrival time and retries of old runs.
function scopeOf(run) {
  const ci = run.ci;
  if (!ci) return 'Local import · ' + run.branch;
  if (ci.event === 'pull_request') return 'PR #' + ci.pr + ' → ' + run.branch;
  if (ci.event === 'workflow_dispatch') return 'Manual run · ' + run.branch;
  return 'Branch · ' + run.branch;
}
function latestFirst(a, b) {
  if (a.ci && b.ci) {
    return b.ci.number - a.ci.number || b.ci.run_id - a.ci.run_id || b.ci.attempt - a.ci.attempt;
  }
  if (Boolean(a.ci) !== Boolean(b.ci)) return a.ci ? -1 : 1;
  return b.scanned_at.localeCompare(a.scanned_at);
}
if (typeof module !== 'undefined') module.exports = {scopeOf, latestFirst};
