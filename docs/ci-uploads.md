# Scans from CI (Forgejo Actions, GitHub Actions, GitLab CI...)

A CI pipeline can send the code of a repository to CodeCek instead of CodeCek cloning it.
This is the way to scan **private repositories on Codeberg** (or on any Forgejo, GitLab or
self-hosted forge): CodeCek never needs a credential for the repository host.

The pipeline runs `git archive --format=tar.gz HEAD` and POSTs the archive to the project's
upload address with an **upload token**. The scan then shows up in the project like any other,
for all its members, marked **from CI**.

## Set it up

1. **Create the project**: on the *Projects* page, section *Add a project without scanning*,
   paste the repository's URL and click *Add project*. Nothing is scanned: the project is
   created empty and you land on its page, where you are the **owner**. If you already have a
   project for that repository you are taken to it instead (you must be its owner to create
   tokens). For a private GitHub repository with the CodeCek App installed, your GitHub account
   must be able to read it, and the project is marked private, as after a scan.
2. **Create an upload token**: on the project page, section *Scans from CI*, give it a name
   (for example `codeberg-actions`) and click *Create upload token*. Copy the token: it is shown
   only once (CodeCek keeps only a hash). The page also shows the upload address.
3. **Store the token as a secret** of the repository on Codeberg: *Settings → Actions →
   Secrets*, name `CODECEK_TOKEN`.
4. **Add the workflow** `.forgejo/workflows/codecek.yml` (replace the address with the one
   shown on the project page, and `docker` with a label of your runner):

   ```yaml
   on:
     push:
       branches: [main]
   jobs:
     codecek:
       runs-on: docker
       steps:
         - uses: actions/checkout@v4
         - name: Send the code to CodeCek
           run: |
             git archive --format=tar.gz -o /tmp/src.tar.gz HEAD
             curl --fail-with-body -sS -X POST \
               -H "Authorization: Bearer ${{ secrets.CODECEK_TOKEN }}" \
               -H "X-Commit: ${{ github.sha }}" \
               -H "X-Branch: ${{ github.ref_name }}" \
               --data-binary @/tmp/src.tar.gz \
               https://<your-host>/api/projects/<project id>/uploads
   ```

   The job's image needs `git` and `curl` (the `node` images commonly used by runners usually have both).
   The answer is `202` with the scan's id and address; the step does not wait for the scan.

The same request works from GitHub Actions or GitLab CI (use their own variables for the commit
and the branch).

## What the token can and cannot do

- It sends scans to **its own project only**. It cannot read anything: not the results, not the
  members, not other projects. A valid token of another project is refused like a wrong one.
- At most 20 uploads per hour per token, and the limits of the person who created the token
  apply to all their tokens together: 30 uploads per hour and 2 running scans (web scans count
  too), and 10 active tokens in all their projects. The archive is at most 25 MiB compressed and must arrive within 10 minutes.
  When the server's upload folder is full or the disk is nearly full, uploads are refused
  with 503: retry later. Larger repositories: exclude what does not need scanning with `.gitattributes`
  (`export-ignore`), which `git archive` honours.
- Owners see the tokens of the project (name, created, last used) and **revoke** them there; a
  revoked token stops working at once. Revoke a token as soon as it may have leaked.
- A token also stops working while the person who created it is blocked or is no longer an owner
  or scanner of the project (removed, left, or demoted to viewer). It works again if that person
  is unblocked or added back; revoke it if it should never come back.
- **What the pipeline reports is not verified.** The commit and branch come from the CI, and
  whoever holds the token can send any code. CodeCek marks these scans "from CI" and the
  commit "(reported)". A leaked token cannot read anything, but it can add misleading scans to
  the project's history until it is revoked.
- **Who sees the results depends on the members you add.** CodeCek cannot ask Codeberg (or a
  GitHub repository without the CodeCek App) who can read the repository, so for these projects
  it does not check: every member sees the findings of the private code. Add only people who
  should see them.

## How the archive is handled

- The API checks the token, the headers and the limits **before reading the body**, then
  streams the body to a temporary file with a hard size limit, and checks that it is gzip. It
  does not open it.
- The fetcher (the component built for untrusted input) unpacks it into the job's workspace:
  only regular files and directories; links, devices and FIFOs are skipped; no absolute paths or
  `..`; at most 200 MB and 50 000 files unpacked, counted while unpacking (archive bombs stop
  early). Then the same clean-up as for clones runs, and the scan goes on as usual.
- The archive is deleted once the fetcher has used it (or after two hours if it never did).
