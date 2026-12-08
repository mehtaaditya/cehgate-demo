// Update the bot's own gate comment when a PR is scanned again.
module.exports = async function updateComment(github, context, summary) {
  const marker = '<!-- cehgate-v2 -->';
  const issue = {...context.repo, issue_number: context.issue.number};
  const comments = await github.paginate(github.rest.issues.listComments, issue);
  const previous = comments.find(c => c.user?.login === 'github-actions[bot]' && c.body?.startsWith(marker));
  const body = marker + '\n' + summary;
  if (previous) {
    await github.rest.issues.updateComment({...context.repo, comment_id: previous.id, body});
  } else {
    await github.rest.issues.createComment({...issue, body});
  }
};
