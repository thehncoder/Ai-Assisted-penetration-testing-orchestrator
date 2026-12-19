# AI-Assisted Penetration Testing Orchestrator

I built this Python project to make security findings easier to review. When a tool flags something, I want to know what it saw, how serious it is, and what I can do about it.

The project brings those details together in one report. I can review it in a local dashboard or open the HTML, Markdown, or JSON files in `reports/`.

## Where AI fits in

By default, the project uses rules to review findings. You can use it without an API key.

An optional language model can give a second opinion on some findings. If the model fails to respond or returns an answer the tool can't read, the tool falls back to rules. The JSON report records how often that happened.

## What I've tested

The [sample report](benchmark/pipeline_evaluation_report.json) covers 22 cases in a local test app. The rules flagged all 11 known issues and left the 11 clean cases unflagged.

The second run used a mock AI service that repeated the rule engine's decisions. That helped check the integration. I still need to measure whether a real model improves the results.

## Before you use it

Only test systems you have permission to assess. Keep the dashboard local and check reports for sensitive information before sharing them.

[Harshit Nigam](https://github.com/thehncoder) · [Portfolio](https://mrhn.in) · [MIT License](LICENSE)
