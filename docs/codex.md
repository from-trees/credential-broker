# Native Codex authentication

OpenAI documents [device login from the native Codex CLI on a headless host](https://learn.chatgpt.com/docs/auth#login-on-headless-devices). The person operating the CLI starts the login and completes approval on OpenAI's site. The workspace must permit device-code login. OpenAI's [website Sign in with ChatGPT documentation](https://developers.openai.com/siwc/website) describes registered identity sign-in, without an eligible Business subscription grant for this hosted broker. The [app-server authentication guide](https://learn.chatgpt.com/docs/app-server#auth-endpoints) excludes hosted services.

## Phone enrollment

Open the broker on the phone and sign in as the owner. **Run codex login --device-auth** starts a real Codex CLI process in a dedicated cloud container. The console displays that process's output with the original provider warning intact. The console offers a copy button and opens the official OpenAI sign-in page in a separate tab. Use the controls only for a native login you started. The code stays in the console until you copy it. Follow the native prompt only after starting this specific login yourself. The native CLI handles the OpenAI exchange. The browser receives neither the OAuth cache nor the OAuth tokens.

The broker persists the isolated native file automatically, even if the browser leaves after the operator approves. The Durable Object polls its private container and destroys it after saving the file. The flow requires neither the Mac nor a local terminal. End-to-end device sign-in must be verified after deployment against the intended workspace. If the command cannot use device login, browser-only authorization through this broker is unavailable.

## Autonomous maintenance

The checkout and check-in lease serializes maintenance and trusted runner access. Maintenance uses the documented, read-only [\`codex cloud list\`](https://learn.chatgpt.com/docs/cli/reference#codex-cloud) command. It lists at most one recent cloud task and discards the output. It does not create a task or run inference. In the pinned [CLI source](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/cloud-tasks/src/lib.rs), the command loads the native auth manager, which [refreshes near token expiry](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/login/src/auth/manager.rs). The Durable Object schedules the check within that native refresh window, saves any updated cache, and schedules another check. Non-JWT access tokens use a daily check. A failed check with a returned cache can retry later. An interrupted operation with no replacement cache requires reauthorization.

The private `NativeCodexRunner` binding assigns the oldest waiting request to an available session. The broker validates the selected cache and saves any rotation before granting it exclusively to one runner. Separate sessions can be used in parallel. Enroll each session separately under the same intended ChatGPT Business workspace. The first slot retains the original enrolled session. Sign in through the native prompt for each additional slot.

The broker limits the number of available sessions to three by default. Métis needs its own reviewed integration and sufficient execution capacity to use them. API-key sessions are rejected.

## Métis findings

The existing [experiment](https://github.com/noahpeters/metis/blob/main/docs/cloud-codex-experiment.md) starts standalone Codex in Cloudflare Containers and loads a dedicated subscription auth cache from an encrypted Worker secret. At GitHub revision `852b12165f5bbcb9f2562a1ad24117f741b45ef3`, [execute.mjs](https://github.com/noahpeters/metis/blob/852b12165f5bbcb9f2562a1ad24117f741b45ef3/runtime/container/execute.mjs) writes that cache into a temporary directory. It reads the changed file only to filter credentials from output and then removes the directory. Refresh results are discarded and a replacement container starts from the original secret.

The [repository adapter operations](https://github.com/noahpeters/metis/blob/main/docs/repository-adapters-operations.md) show separate capture and publisher stages. A completed change package can be published again without invoking Codex. The integration should preserve that separation and retain the existing authentication path during migration. This investigation is read-only. The GitHub copy is evidence, not authorization to change its review route.
