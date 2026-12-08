const assert = require('node:assert/strict');
const update = require('../action/comment.cjs');
const comments = [{id: 1,user:{login:'someone-else'},body:'<!-- cehgate-v2 -->'}];
const issues = {
  listComments() {},
  async createComment({body}) { comments.push({id: 2,user:{login:'github-actions[bot]'},body}) },
  async updateComment({comment_id,body}) { comments.find(c=>c.id===comment_id).body=body }
};
(async()=>{
  const github={rest:{issues},paginate:async()=>comments};
  const context={repo:{owner:'example',repo:'service'},issue:{number:17}};
  await update(github,context,'FAIL');
  await update(github,context,'PASS');
  assert.equal(comments.length,2);
  assert.equal(comments[1].body,'<!-- cehgate-v2 -->\nPASS');
  assert.equal(comments[0].body,'<!-- cehgate-v2 -->');
  console.log('Verified bot comment creation and update using a simulated GitHub API');
})().catch(e=>{console.error(e);process.exitCode=1});
