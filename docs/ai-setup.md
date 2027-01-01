# Explain the problems with an AI

English | [Français](fr/ai-setup.md)

This guide is for everyone. You do not need to know anything about AI. At the end, you have a report that explains each
problem in simple words.

An AI is **optional**. It is off by default, and Patchwork works completely without it.

- [What the AI does](#what-the-ai-does)
- [What leaves your computer](#what-leaves-your-computer)
- [Which one to choose](#which-one-to-choose)
- [On my computer, with Ollama](#on-my-computer-with-ollama): the shortest way
- [On my computer, with another program](#on-my-computer-with-another-program)
- [Online, step by step](#online-step-by-step)
- [The online services](#the-online-services)
- [In the report](#in-the-report)
- [Time and number of requests](#time-and-number-of-requests)
- [When it does not work](#when-it-does-not-work)
- [Protect your key](#protect-your-key)

## What the AI does

It explains each problem in one or two sentences. This is a real example, written by Llama 3.2 for jQuery 3.4.1:

> The installed version of jQuery (3.4.1) is not fixed for two XSS flaws, which are fixed in version 3.5.0 or later.
> Update to 3.5.0 or later to address the security vulnerabilities.

It **never writes the steps of the fix**. The steps always come from the knowledge base of Patchwork, which people have
checked.

The AI only explains the problems that have a fix in this knowledge base. It writes in English, like the rest of the
report.

## What leaves your computer

| | With an AI on your computer | With an online AI |
|---|---|---|
| Name and version of the component, for example `nginx 1.18.0` | stays | **sent** |
| Text of its fix in Patchwork | stays | **sent** |
| Address of the site | stays | stays |
| Pages of the site | stay | stay |
| Report | stays | stays |

An online service also sees your account and your IP address.

## Which one to choose

| | On my computer | Online |
|---|---|---|
| Price | Free | Free with limits, or paid: see [the table](#the-online-services) |
| What you need | About 2 GB of disk for the model, and a recent computer. A graphics card helps, but is not needed | An account and a key |
| Speed | 24 to 76 seconds for each text on a laptop without a graphics card | Usually a few seconds for each text |
| Privacy | Nothing leaves your computer | The service receives the texts of the table above |

**No opinion? Take Ollama, on your computer.** It is free, nothing leaves your computer, and there is nothing to set.

## On my computer, with Ollama

You need Patchwork first: see [Installation](../README.md#installation).

### 1. Install Ollama

- **Windows**: download the installer on [ollama.com/download](https://ollama.com/download) and open it. Then open a new
  terminal.
- **Linux**: run this command.

```
curl -fsSL https://ollama.com/install.sh | sh
```

To check it:

```
ollama --version
```

You should see a version number.

### 2. Download the model

```
ollama pull llama3.2:3b
```

It downloads about 2 GB, only once. You should see `success` at the end.

### 3. Check that it works

```
patchwork ai test
```

You should see this. The number of seconds changes:

```
AI: Ollama
Address: http://127.0.0.1:11434
Model: llama3.2:3b
Waiting for its answer, 180 seconds at most.
It works: an explanation that passes the checks, in 41 second(s).
To use it, add this to a scan: --ai local --format html
```

The line that matters is `It works`. On a slow computer, one more line says that a scan can take several minutes: this
is normal.

You do not see `It works`? Go to [When it does not work](#when-it-does-not-work).

### 4. Scan your site

Replace `https://your-site.example` with the address of your site:

```
patchwork scan https://your-site.example --i-am-authorized --check-cve --ai local --format html
```

You should see these lines near the end. The numbers depend on your site:

```
Local AI explanations requested (Ollama on this computer, model llama3.2:3b).
AI explanation: text 1 of 2.
AI explanation: text 2 of 2.
AI explanations: 2 remediation(s) explained, 0 without an explanation.
Report written: patchwork-report.html
```

If Patchwork says that the report already exists, add `--force` to replace it.

### 5. Open the report

Open `patchwork-report.html` in your browser. The explanations are just above the steps: see [In the
report](#in-the-report).

No site to scan? Use the small server of the [first scan](../README.md#first-scan), and add `--ai local` to its second
command.

## On my computer, with another program

Patchwork also knows these programs. They need two lines in the settings file: the program and the model.

| Program | Value to write | How to start its server | Address that Patchwork uses |
|---|---|---|---|
| [LM Studio](https://lmstudio.ai) | `lmstudio` | In the Developer tab, click "Start server", or run `lms server start` | `http://127.0.0.1:1234/v1` |
| [Docker Model Runner](https://docs.docker.com/ai/model-runner/) | `docker` | In the settings of Docker Desktop, AI tab, turn on "Enable Docker Model Runner" and "Enable host-side TCP support". With Docker Engine on Linux, there is nothing to turn on | `http://127.0.0.1:12434/engines/v1` |
| [llama.cpp](https://github.com/ggml-org/llama.cpp) | `llamacpp` | `llama-server -m model.gguf` | `http://127.0.0.1:9931/v1` |
| [vLLM](https://docs.vllm.ai) | `vllm` | `vllm serve <model>` | `http://127.0.0.1:8000/v1` |
| Another program with the same format as OpenAI | `other` | See its documentation | None: write it in `PATCHWORK_AI_URL` |

1. Download a model in the program, and start its server.
2. Create the settings file with this command. It shows where the file is, and how to open it:

   ```
   patchwork ai setup
   ```

3. Open the file and write the value of the table. For example, for LM Studio:

   ```
   PATCHWORK_AI_PROVIDER=lmstudio
   ```

4. Save the file, then run this command. It shows the names of your models:

   ```
   patchwork ai test
   ```

5. Write one of these names after `PATCHWORK_AI_MODEL=`, save the file, and run `patchwork ai test` again. You should
   see `It works`.
6. Scan your site with `--ai local --format html`, as with Ollama.

If your program uses another address, write it after `PATCHWORK_AI_URL=`. With `--ai local`, Patchwork only accepts an
address of your own computer, such as `http://127.0.0.1:8080/v1`.

**Another model of Ollama?** Download it with `ollama pull`, then write its name after `PATCHWORK_AI_MODEL=`. Be careful
with the cloud models of Ollama: they run on its servers. Patchwork refuses them when their name ends with `cloud`, but
it cannot recognize one that you copied under another name. Ollama explains [how to turn them
off](https://docs.ollama.com/faq).

## Online, step by step

### 1. Create your account and your key

Choose a service in [the table](#the-online-services). Create your account on its site, then a key on its page of keys.
A key is a long password for programs. The site often shows it only once: keep the page open until step 3.

### 2. Create the settings file

```
patchwork ai setup
```

You should see where the file is, and the command that opens it. On Windows:

```
Settings file created: C:\Users\you\.patchwork\.env
Open it, fill in what you need, then save it:
  notepad "C:\Users\you\.patchwork\.env"
To check it: patchwork ai status
```

On Linux, the command starts with `nano`. Copy this command, and run it.

### 3. Fill in four lines

The lines are already in the file: complete them, do not add them again. This is the example of Groq:

```
PATCHWORK_AI_PROVIDER=groq
PATCHWORK_AI_MODEL=openai/gpt-oss-120b
PATCHWORK_AI_ONLINE=yes
GROQ_API_KEY=paste-your-key-here
```

- `PATCHWORK_AI_PROVIDER`: the service, with the value of the table.
- `PATCHWORK_AI_MODEL`: the model, with the name of the table.
- `PATCHWORK_AI_ONLINE`: your agreement. `yes` means that you accept to send [these texts](#what-leaves-your-computer).
  Without it, nothing is sent.
- The key: each service has its own line. Patchwork only sends a key to its own service.

Save the file: `Ctrl+S` in Notepad; `Ctrl+O`, `Enter`, then `Ctrl+X` in nano.

### 4. Check that it works

```
patchwork ai test
```

You should see this. The number of seconds changes:

```
AI: Groq
Address: api.groq.com
Model: openai/gpt-oss-120b
Waiting for its answer, 60 seconds at most.
It works: an explanation that passes the checks, in 2 second(s).
To use it, add this to a scan: --ai online --format html
```

This check sends one request, about an example and never about your site.

### 5. Scan your site

```
patchwork scan https://your-site.example --i-am-authorized --check-cve --ai online --format html
```

Before the first request, Patchwork says again what is sent, and to whom. Then open `patchwork-report.html` in your
browser.

To stop using the online AI, scan without `--ai online`: nothing is sent to it.

## The online services

We read these pages on **1 January 2027**. Prices and rules change: open the links before you choose. The order is the
one of the settings file. For Scaleway, we read the source of its documentation, on GitHub.

| Value to write | Price | Where | How long the texts are kept | Used for training | Model to write | Page of the keys |
|---|---|---|---|---|---|---|
| `groq` | [Free with limits](https://console.groq.com/docs/rate-limits): 100 requests a day for this model | [United States](https://console.groq.com/docs/your-data) | [Not kept by default](https://console.groq.com/docs/your-data); 30 days at most after an error or an abuse | [No](https://console.groq.com/docs/legal/services-agreement) | `openai/gpt-oss-120b` | [Groq](https://console.groq.com/keys) |
| `mistral` | [Paid](https://docs.mistral.ai/admin/billing-usage/usage-limits): the free mode does not include the use by programs | [European Union by default](https://help.mistral.ai/en/articles/347629) | [30 days](https://legal.mistral.ai/terms/privacy-policy) | [Possible, unless you refuse](https://help.mistral.ai/en/articles/455207) in your account | `mistral-small-latest` | [Mistral](https://console.mistral.ai/api-keys) |
| `openrouter` | [Some free models](https://openrouter.ai/docs/api/reference/limits.md): 50 requests a day | Depends on the host of the model | [Depends on the host](https://openrouter.ai/docs/guides/privacy/provider-logging.md); [OpenRouter itself keeps nothing by default](https://openrouter.ai/docs/guides/privacy/data-collection.md), [except for some models, only to prevent abuse](https://openrouter.ai/docs/guides/features/zdr.md) | Depends on the host and on [a setting of your account](https://openrouter.ai/settings/privacy) | `openrouter/free` | [OpenRouter](https://openrouter.ai/settings/keys) |
| `scaleway` | [1 million free tokens, then paid](https://www.scaleway.com/en/docs/generative-apis/faq/) | France | [Not kept](https://www.scaleway.com/en/docs/generative-apis/security/data-privacy/); two weeks at most after an error or an abuse | No, same page | `mistral-small-3.2-24b-instruct-2506` | [Scaleway](https://console.scaleway.com/iam/api-keys) |
| `ovhcloud` | [Paid](https://www.ovhcloud.com/en/public-cloud/ai-endpoints/catalog/) | European Union, same page as the keys | [Not kept](https://docs.ovhcloud.com/en/guides/public-cloud/ai-machine-learning/ai-endpoints-capabilities) | No, same page as the keys | `Mistral-Small-3.2-24B-Instruct-2506` | [OVHcloud](https://www.ovhcloud.com/en/public-cloud/ai-endpoints/) |
| `openai` | [Paid](https://developers.openai.com/api/docs/pricing) | Not said on the pages that we read | [30 days](https://developers.openai.com/api/docs/guides/your-data.md) | [No, unless you accept](https://developers.openai.com/api/docs/guides/your-data.md) | `gpt-6-luna` | [OpenAI](https://platform.openai.com/api-keys) |
| `anthropic` | [Paid](https://platform.claude.com/docs/en/about-claude/pricing) | [Anywhere by default](https://platform.claude.com/docs/en/manage-claude/data-residency) | [30 days](https://privacy.claude.com/en/articles/7996866) | [No, unless you accept](https://privacy.claude.com/en/articles/7996868) | `claude-haiku-5-5` | [Anthropic](https://platform.claude.com/keys/api-keys) |

Before you choose:

- **Mistral**: its free mode can use your texts for training. It does not work with Patchwork: you need to buy credits,
  or a plan that includes the API. You can also [refuse the training](https://help.mistral.ai/en/articles/455207) with
  these.
- **OpenRouter** passes the texts to other companies, called hosts. Each one has its own rules. Choose what you accept
  in [the privacy settings](https://openrouter.ai/settings/privacy) of your account. With `openrouter/free`, the model
  changes from one request to the next.
- **OVHcloud**: the key is created in the OVHcloud console: Public Cloud, your project, AI Endpoints, API keys. The
  project needs a means of payment.
- **Anthropic** (Claude): create a key that is **limited to a single workspace**. A key for the whole organization does
  not work here. The model can also refuse to talk about a security flaw: the report then keeps our text for this
  problem.
- **OpenAI** and **Anthropic** can keep a text longer if it seems to break their rules (2 years at most at Anthropic),
  or if the law asks for it. A text about a security flaw can be reported by mistake.

**Another service with the same format as OpenAI?** Write `other-online` as the service, its address in `https://` after
`PATCHWORK_AI_URL=`, the name of its model, and its key after `PATCHWORK_AI_KEY=`.

## In the report

The explanation is in the card of each problem, just above the steps. Its title is **"In simple words (written by an AI,
to be verified)"**. Under it, the report always says:

> The steps below come from the validated knowledge base, not from the AI. If this text says something else, follow the
> steps.

Why this sentence? Patchwork checks each text. It refuses, for example, a version number that is not in our data, a
command, a link, or a sentence that says that there is no risk. But no rule can see every wrong meaning. **If the text
and the steps do not agree, the steps are right.**

When a text is refused or missing, the title is "No explanation by the AI", with the reason. The steps are still there,
and the exit code of the scan does not change.

The explanations are only in the reports, never in the terminal. This is why `--ai` needs `--format`.

## Time and number of requests

- **Time**: with Llama 3.2, on a laptop without a graphics card, each text takes 24 to 76 seconds.
- **Requests**: the same text is asked for only once. The 33 CVEs of our demo need 4 requests. A site with 164 CVEs
  needed 3, and its whole scan took 2 minutes 26 seconds, with the data of NVD already on the computer.
- **Next scans**: the answers are kept for 30 days on your computer. A new scan of the same site asks for nothing again.
  To ask again anyway, add `--no-ai-cache`.

## When it does not work

Start with this command. It says what is wrong and what to do:

```
patchwork ai test
```

### On your computer

| Message | What it means | What to do |
|---|---|---|
| `Ollama does not answer at http://127.0.0.1:11434.` | Ollama is not started | Open the Ollama application, or run `ollama serve`, then try again |
| `Ollama does not have this model.` | The model is not downloaded, or its name has a mistake | Run `ollama pull llama3.2:3b`, or write one of the names of the list after `PATCHWORK_AI_MODEL=` |
| `No model is chosen.` | This program needs the name of a model | Write one of the names of the list after `PATCHWORK_AI_MODEL=` |
| `No answer after 180 seconds` | The computer is too slow for this model, or too busy | Close other programs and try again, or choose a smaller model or an online AI |
| `runs on the servers of Ollama, not on this computer` | It is a cloud model | Choose another model |

### Online

| Message | What it means | What to do |
|---|---|---|
| `Nothing was sent: an online AI needs your agreement.` | The line of the agreement is not `yes` | Write `PATCHWORK_AI_ONLINE=yes`, if you agree |
| `GROQ_API_KEY is not set: Groq needs your own key.` | The line of the key is empty | Paste your key on this line, and save the file |
| `Groq refused the key (401).` | The key is wrong, incomplete or deleted | Copy it again, or create another one |
| `Groq says that your account has no credit left (402).` | The service wants a payment. With Mistral, this is also the answer of the free mode | Add credit on the site of the service, or choose another one |
| `Groq does not accept this account or this country (403).` | The service refuses your account | See your account on its site, or choose another service |
| `Groq does not know this model (404).` | The name of the model has a mistake, or the model was removed | Write one of the names of the list after `PATCHWORK_AI_MODEL=` |
| `Groq says that a limit is reached, or that your account has no credit left (429).` | Too many requests today, or no credit | Wait until tomorrow, or see your account |
| `Groq asks to wait for 20 second(s) (429).` | Too many requests in a short time | Nothing: a scan waits by itself, if the wait is 60 seconds or less |
| `Groq is not available now (503).` | The service has a problem | Try again later |
| `Anthropic answered HTTP 400.` | Often, a key for the whole organization | Create a key that is limited to a single workspace |

### In both cases

| Message | What it means | What to do |
|---|---|---|
| `The model answered, but its explanation was refused.` | The text did not pass our checks | Try again. If it happens often, choose another model |
| `--ai only makes sense with --format` | The explanations are only in the reports | Add `--format html` |
| `PATCHWORK_AI_PROVIDER (settings file) is groq, an online AI: use --ai online.` | The option and the settings do not say the same thing | Use the option that the message gives |
| `unknown setting`, with the number of a line | The name of a setting has a mistake | Correct this line of the settings file |

During a scan, the line `AI explanations: 2 remediation(s) explained, 1 without an explanation.` is followed by the
reason. **The scan always finishes, with or without the AI.**

To see your settings without sending anything, run `patchwork ai status`. It never shows a key.

A setting can also be an environment variable with the same name. It then wins over the file: if a change in the file
does nothing, look for `(environment)` in `patchwork ai status`.

## Protect your key

Someone who has your key can use your account, and you pay. So:

- write it only in the settings file. Never in a command: terminals keep a history;
- never add it to Git, and never show it in a screenshot or in an issue;
- never send the settings file to anyone;
- give it a spending limit on the site of the service, if it offers one.

**Your key leaked?** Delete it at once on the site of the service, then create another one. Removing it from a message
or from Git is not enough.

You stop using Patchwork? Uninstalling it does not delete the folder `.patchwork` of your home folder, which has the
settings file. Delete this folder by hand.

Developers can read how this layer works in [`ai.md`](ai.md).
