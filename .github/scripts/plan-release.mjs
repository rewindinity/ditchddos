// Decides what a release run does with each platform. Used by .github/workflows/release.yml, which
// lists the platforms in PLATFORMS. The rewindinity repositories share this file unchanged.
//
// Every platform has one workflow input called "<id>_run_id":
//   empty             build it now on a runner hosted by GitHub
//   0                 leave it out of the release
//   1                 build it now on our self-hosted runner
//   any other number  reuse the files built by that Release run
//
// Fields of a platform: id, name (its artifact is "release-<name>"), hosted (GitHub's runner),
// self_hosted (our runner; without it 1 builds on GitHub's), and anything else the build job needs.

export function planRelease(tag, platforms, inputs = {}) {
  if (!/^v\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(tag)) {
    throw new Error(`Invalid release tag '${tag}' (expected something like v1.2.0 or v1.2.0-rc.1)`);
  }
  const plan = { tag, build: [], docker: [], reuse: [], notes: [] };
  for (const { id, hosted, self_hosted, ...platform } of platforms) {
    const value = String(inputs[`${id}_run_id`] ?? "").trim();
    if (!/^[0-9]*$/.test(value)) {
      throw new Error(`${id}_run_id must be empty, 0, 1 or a workflow run ID, got '${value}'`);
    }
    const number = Number(value);
    if (value !== "" && number === 0) continue;
    if (number > 1) {
      plan.reuse.push({ name: platform.name, run_id: value });
      continue;
    }
    if (number === 1 && !self_hosted) {
      plan.notes.push(`${platform.name} has no self-hosted runner; building it on ${hosted}`);
    }
    const runner = number === 1 && self_hosted ? self_hosted : hosted;
    plan[id === "docker" ? "docker" : "build"].push({ ...platform, runner });
  }
  if (!plan.build.length && !plan.docker.length && !plan.reuse.length) {
    throw new Error("Every platform is set to 0, so there is nothing to release");
  }
  return plan;
}

/** Fails early, instead of after an hour of building, when files to reuse are not there. */
async function checkReusedArtifacts(reuse, sha, { github, context, core }) {
  if (!reuse.length) return;
  const runOf = async (run_id) =>
    (await github.rest.actions.getWorkflowRun({ ...context.repo, run_id })).data;
  const current = await runOf(context.runId);
  for (const { name, run_id } of reuse) {
    // A run of a pull request can upload an artifact of any name.
    const run = await runOf(Number(run_id));
    if (
      run.workflow_id !== current.workflow_id ||
      !["push", "workflow_dispatch"].includes(run.event)
    ) {
      throw new Error(`Run ${run_id} is not a run of this release workflow`);
    }
    // Not an error: a run started by hand for an existing tag names its branch's commit here.
    if (run.head_sha !== sha) {
      core.warning(
        `Run ${run_id} was started at ${run.head_sha}, and this release is ${sha}: ` +
          `check that its files are of this version`,
      );
    }
    const { data } = await github.rest.actions.listWorkflowRunArtifacts({
      ...context.repo,
      run_id: Number(run_id),
      name: `release-${name}`,
    });
    if (!data.artifacts.some((artifact) => !artifact.expired)) {
      throw new Error(`Run ${run_id} has no usable 'release-${name}' artifact (missing or expired)`);
    }
  }
}

/** The commit an existing tag points to, or null when there is no such tag. */
async function tagCommit(tag, { github, context }) {
  try {
    const { data } = await github.rest.git.getRef({ ...context.repo, ref: `tags/${tag}` });
    if (data.object.type !== "tag") return data.object.sha;
    const annotated = await github.rest.git.getTag({ ...context.repo, tag_sha: data.object.sha });
    return annotated.data.object.sha;
  } catch (err) {
    if (err.status === 404) return null;
    throw err;
  }
}

/** Entry point for actions/github-script. */
export default async function run({ github, context, core }) {
  try {
    const manual = context.eventName === "workflow_dispatch";
    const inputs = manual ? (context.payload.inputs ?? {}) : {};
    const tag = manual ? (inputs.release_tag ?? "").trim() : context.ref.replace("refs/tags/", "");
    const plan = planRelease(tag, JSON.parse(process.env.PLATFORMS), inputs);
    // A tag that exists is built as it is; a new one is created on the chosen branch when published.
    const existing = manual ? await tagCommit(tag, { github, context }) : context.sha;
    const sha = existing ?? context.sha;
    await checkReusedArtifacts(plan.reuse, sha, { github, context, core });
    for (const note of plan.notes) core.notice(note);
    core.info(JSON.stringify(plan, null, 2));
    core.setOutput("tag", tag);
    core.setOutput("sha", sha);
    core.setOutput("new_tag", String(existing === null));
    for (const key of ["build", "docker", "reuse"]) core.setOutput(key, JSON.stringify(plan[key]));
  } catch (err) {
    core.setFailed(err.message);
  }
}
