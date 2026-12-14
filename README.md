# ledger-api - NimbusPay

A small ledger service (Express, in-memory). Your job in the lab: build its trusted delivery pipeline.

- Image repos: `<project>-docker-{dev,staging,prod}-local`; dependencies: `<project>-npm`; base images: `<project>-docker`.
- Application in AppTrust: `<project>-ledger-api`.
- Fork this repository, then run `lab-connect` in the lab terminal. It sets the repo variables: `JF_URL`, `JF_HOST`, `JF_USER`, `PROJECT_KEY`, `EVIDENCE_KEY_ALIAS`; secrets `JF_ACCESS_TOKEN`, `JFROG_CLI_SIGNING_KEY`.

Ask your agent: "Implement challenge 1 with the trusted-delivery skill." (the skill is installed in the lab sandbox, not in this repo).

## Local npm

`.npmrc` reads `NPM_REGISTRY`, `NPM_REGISTRY_PATH` and `NPM_TOKEN` from the environment (any `npm` command fails with "Invalid URL" if they are unset). The lab terminal exports them for you.

