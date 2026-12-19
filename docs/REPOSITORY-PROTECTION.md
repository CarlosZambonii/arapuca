# Protecting main

`main` has no branch protection and no ruleset (checked 18 December
2026: the protection endpoint answers 404 and the ruleset list is
empty). CI, CodeQL and the container publish are separate workflows
with no `needs` between them, so a push to `main` builds, signs and
publishes `:latest` even when the tests are red. That has already
happened: one push had CI, Container and CodeQL red on `main` and
the next merge went over the top. The cosign signature attests where
the image came from, not that it passed anything.

This is repository configuration, so only the repository owner can
turn it on. Nothing in the tree can do it, which is why this file
exists: the exact steps, ready to run once.

## The rule to create

One ruleset on the default branch:

* no deletion, no force push;
* changes land through a pull request (zero required approvals: this
  is a one person repository, the point is the checks, not review);
* the required status checks below must be green before merging;
* GitHub Actions bypasses the rule, because the IoC, live map and
  report workflows commit data (`iocs/`, `reports/`, `web/data/`)
  straight to `main` on a schedule. Without the bypass those jobs
  start failing the day the rule is created. Know what that grants:
  the bypass is for the Actions app, not for those three workflows,
  so any workflow run in this repository can push past the rule.
  That is the price of the scheduled data commits; the alternative
  is a separate branch or a fine-grained token for them.
* Each required check names the GitHub Actions integration
  (`integration_id` 15368). Without it, any app that can report a
  status with the same context name satisfies the check.

## Required checks

Every check that runs on a pull request that touches code:

| Workflow | Checks |
|----------|--------|
| CI | Static checks, Validate Terraform and Ansible, Python tooling, Build x86_64 gcc, Build x86_64 clang, Build arm64 gcc, Build arm64 clang, ASan and UBSan, ThreadSanitizer, Coverage, Fuzz smoke, clang-tidy |
| CodeQL | Analyse c-cpp, Analyse python |

Two deliberate exclusions:

* **Container (Build linux/amd64, Build linux/arm64)** is path
  filtered: it only runs when the pull request touches the image
  inputs. A required check that never reports blocks the merge
  forever, so it cannot be required while the filter exists. It
  still runs, and still goes red in public, on every change that
  can break the image. Requiring it means removing the path filter
  and building the image on every pull request, documentation
  included; that is a fair trade either way, but it is a trade.
* **The pinned image is a signed main build** verifies the digest
  pinned in the playbook against the registry. Requiring it would
  let a registry outage block every merge, and it checks the last
  deploy, not the change under review.

One consequence to know before turning it on: CI and CodeQL ignore
`iocs/**` and `reports/**`, so a human pull request that changes
only data never reports the required checks and cannot merge
without an admin bypass. The scheduled workflows are unaffected,
they bypass as GitHub Actions and push directly.

## Creating it

Save this as `ruleset.json` (the bypass actor 15368 is the GitHub
Actions app, verified against `gh api /apps/github-actions`) and
create the ruleset:

```bash
gh api --method POST repos/CarlosZambonii/arapuca/rulesets \
  --input ruleset.json
```

```json
{
  "name": "main is protected",
  "target": "branch",
  "enforcement": "active",
  "bypass_actors": [
    {
      "actor_id": 15368,
      "actor_type": "Integration",
      "bypass_mode": "always"
    }
  ],
  "conditions": {
    "ref_name": {
      "include": [
        "~DEFAULT_BRANCH"
      ],
      "exclude": []
    }
  },
  "rules": [
    {
      "type": "deletion"
    },
    {
      "type": "non_fast_forward"
    },
    {
      "type": "pull_request",
      "parameters": {
        "required_approving_review_count": 0,
        "dismiss_stale_reviews_on_push": false,
        "require_code_owner_review": false,
        "require_last_push_approval": false,
        "required_review_thread_resolution": false
      }
    },
    {
      "type": "required_status_checks",
      "parameters": {
        "strict_required_status_checks_policy": false,
        "do_not_enforce_on_create": false,
        "required_status_checks": [
          {
            "context": "Static checks",
            "integration_id": 15368
          },
          {
            "context": "Validate Terraform and Ansible",
            "integration_id": 15368
          },
          {
            "context": "Python tooling",
            "integration_id": 15368
          },
          {
            "context": "Build x86_64 gcc",
            "integration_id": 15368
          },
          {
            "context": "Build x86_64 clang",
            "integration_id": 15368
          },
          {
            "context": "Build arm64 gcc",
            "integration_id": 15368
          },
          {
            "context": "Build arm64 clang",
            "integration_id": 15368
          },
          {
            "context": "ASan and UBSan",
            "integration_id": 15368
          },
          {
            "context": "ThreadSanitizer",
            "integration_id": 15368
          },
          {
            "context": "Coverage",
            "integration_id": 15368
          },
          {
            "context": "Fuzz smoke",
            "integration_id": 15368
          },
          {
            "context": "clang-tidy",
            "integration_id": 15368
          },
          {
            "context": "Analyse c-cpp",
            "integration_id": 15368
          },
          {
            "context": "Analyse python",
            "integration_id": 15368
          }
        ]
      }
    }
  ]
}
```

The same thing by hand: Settings, Rules, Rulesets, New branch
ruleset; target the default branch; tick restrict deletions, block
force pushes and require a pull request before merging with zero
required approvals; tick require status checks to pass and add the
fourteen checks above; under bypass list add the GitHub Actions
app, always allow.

Afterwards, prove it rather than trust it: open a throwaway pull
request with a deliberate test failure and confirm the merge button
stays blocked, then close it. And confirm the next scheduled IoC or
live map run still commits to `main`, which proves the bypass.
