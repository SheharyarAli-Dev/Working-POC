// src/githooks.ts: what the extension says about `asent git-hooks install --auto --json` (backend/cavr/git_hooks.py).
import * as assert from "assert";
import { readGitHooks, gitHooksNotice, GitHooksError } from "../../src/githooks";
import { gitHooksArgs, gitHooksUndoArgs } from "../../src/args";
import { fixtureJson } from "./fixtures";

describe("git hooks", () => {
  it("argument arrays: --auto writes no file; Undo keeps the committed file and records the choice", () => {
    assert.deepStrictEqual(gitHooksArgs("/w/a b"), ["git-hooks", "install", "--auto", "--json", "--repository=/w/a b"]);
    assert.deepStrictEqual(gitHooksUndoArgs("/w"), ["git-hooks", "uninstall", "--keep-files", "--json", "--repository=/w"]);
  });
  it("set: says so and offers Undo", () => {
    const notice = gitHooksNotice(readGitHooks(fixtureJson("git-hooks", "git-hooks-set.json")))!;
    assert.match(notice.text, /core\.hooksPath = \.githooks/);
    assert.deepStrictEqual([notice.undo, notice.details], ["Undo", []]);
  });
  it("kept-existing: nothing was changed; the line to add is in the details, not in the notification", () => {
    const notice = gitHooksNotice(readGitHooks(fixtureJson("git-hooks", "git-hooks-kept.json")))!;
    assert.match(notice.text, /left as they are/);
    assert.doesNotMatch(notice.text, /rev-parse/);
    assert.strictEqual(notice.undo, "Don't show again");
    assert.ok(notice.details.some((line) => line.includes('sh "$(git rev-parse --show-toplevel)/.githooks/pre-commit" || exit 1')));
  });
  it("not-executable: says that commits are not checked", () => {
    const notice = gitHooksNotice(readGitHooks({ hooks_path: "not-executable", line: null, existing: null }))!;
    assert.match(notice.text, /commits are not checked/);
    assert.strictEqual(notice.undo, "Don't show again");
  });
  for (const state of ["already", "connected", "opted-out", "not-ours"]) {
    it(`${state}: no notice`, () => assert.strictEqual(gitHooksNotice(readGitHooks({ hooks_path: state, line: null, existing: null })), null));
  }
  it("refuses anything else", () => {
    for (const bad of [null, [], {}, { hooks_path: "maybe" }, { hooks_path: 3 }]) assert.throws(() => readGitHooks(bad), GitHooksError);
    assert.throws(() => readGitHooks({ error: "not inside a git repository" }), /not inside a git repository/);
  });
});
