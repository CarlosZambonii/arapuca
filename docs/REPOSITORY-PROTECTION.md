# Protecting main

One ruleset, "main is protected", covers the default branch. CI, CodeQL
and the container publish are separate workflows with no `needs` between
them, so without it a push to `main` builds, signs and publishes `:latest`
even when the tests are red. That happened once: one push had CI, Container
and CodeQL red on `main` and the next merge went over the top. The cosign
signature attests where the image came from, not that it passed anything.

This is repository configuration, not code, so this file records what it is
and how to recreate it.

## The rule

One ruleset on the default branch:

* no deletion, no force push;
* changes land through a pull request (zero required approvals: this
  is a one person repository, the point is the checks, not review);
* the required status checks below must be green before merging;
* deploy keys bypass the rule, because the IoC, live map and report
  workflows commit data (`iocs/`, `reports/`, `web/data/`) straight to
  `main` on a schedule. A personal repository cannot name the GitHub
  Actions app as a bypass actor (the API answers 422), so those three
  jobs push with a deploy key instead. Know what that grants: the bypass
  is for every deploy key with write access, so this repository must have
  exactly one, and whoever holds it can push past the rule. Its private
  half exists only as the `DATA_PUSH_KEY` secret, and only the push step
  (`scripts/push_data.sh`) reads it.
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

One consequence to know: CI and CodeQL ignore
`iocs/**` and `reports/**`, so a human pull request that changes
only data never reports the required checks and cannot merge
until the rule is relaxed. The scheduled workflows are unaffected: they
push directly with the deploy key.

## Creating it

First the key. Rotating it is the same four commands, after deleting the
old one under Settings, Deploy keys:

```bash
ssh-keygen -t ed25519 -N "" -C "arapuca data jobs" -f data_push_key
gh repo deploy-key add data_push_key.pub --allow-write --title "data jobs"
gh secret set DATA_PUSH_KEY < data_push_key
shred -u data_push_key data_push_key.pub
```

Then save this as `ruleset.json` and create the ruleset:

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
      "actor_id": null,
      "actor_type": "DeployKey",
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
fourteen checks above; under bypass list add deploy keys, always
allow.

Afterwards, prove it rather than trust it: open a throwaway pull
request with a deliberate test failure and confirm the merge button
stays blocked, then close it. And confirm the next scheduled IoC or
live map run still commits to `main`, which proves the bypass.
