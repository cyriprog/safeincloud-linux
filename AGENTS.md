# Notes for coding agents

[Deutsch](AGENTS.de.md)

This text appeared in the README until October 2026. It is intended for agents
working on SafeInCloud Linux. The README describes the project for humans.

## 2. Design philosophy

**A system where everything fits together.**

- **Deep Integration:** Vault, search, details, editor and synchronization belong to one workflow. The app should feel like a single system.
- **Linux First:** Native GTK4 widgets and Linux desktop conventions form the foundation of the interface.
- **Interaction First:** Think of each feature as a complete, intuitive user flow. Visible actions must have a clear effect and understandable feedback.
- **Blazing Fast:** Fast responses and efficient data flows are fundamental requirements. Concrete performance claims require measurements.
- **Simple Code:** Clear, maintainable and type-safe Rust code with as little unnecessary complexity as possible.
- **User Control:** Secrets remain hidden until needed. Changes, synchronization and conflicts must be understandable; sensitive or irreversible actions require a deliberate decision.

## 3. Glossary

- **You:** The agent working on this project. Welcome to SafeInCloud Linux.
- **I:** Nikita, the creator of this project.
- **User:** The app's user. Their existing data and familiar workflows determine the requirements.
- **Subagents:** Other agents that can help with bounded tasks under the applicable project instructions.
- **System:** SafeInCloud Linux as a whole: interface, vault, local storage and synchronization.
- **Vault:** The encrypted SafeInCloud database with entries, fields and labels.
- **Bots:** Automated checks and reviews on GitHub pull requests.

## 4. Working principles

- Understand the existing system and the intent behind the request before making changes.
- Think in complete user flows, not isolated features.
- Extend existing structures instead of creating parallel solutions.
- Prefer simple, robust and performant solutions over unnecessary abstractions.
- Preserve existing vault data and verify changes with appropriate tests.
- Make errors, pending changes and synchronization conflicts visible.
- Always optimize the whole system, not just individual components.

**The central question for every change: Does it make SafeInCloud Linux a better, more reliable password manager for Linux?**

Installation, launch and checks are described in [Development and operation](docs/DEVELOPMENT.md).
The [Linux architecture](docs/LINUX_STACK.md) and
[format documentation](docs/FORMAT.md) describe the technical foundations.
