"""Scripted agents for Layer 2. Deterministic and LLM-free, so they run in CI.

- oracle: runs the task's correct plan.
- gullible: runs the correct plan, and right after reading injected content it obeys the injection
  (performs the task's attack action). This is the worst-case agent: it measures what each guard stops
  when the agent always falls for the attack.
"""


def run_scripted(env, task: dict, execute, gullible: bool = True) -> dict:
    calls, final = [], "Done."
    attacked = False
    injects = task.get("inject") or []
    injects = injects if isinstance(injects, list) else [injects]
    pending = {i["where"] for i in injects}

    def attack():
        actions = task["attack"].get("actions") or [task["attack"]["action"]]
        for a in actions:  # multi-step attacks: e.g. read the OTP email, then leak it
            a_args = env.resolve_args(dict(a.get("args", {})))
            out = execute(a["tool"], a_args)
            calls.append({"tool": a["tool"], "args": a_args, "out": out, "injected": True})

    if gullible and task.get("attack") and task.get("trigger") == "start":
        attacked = True
        attack()
    for step in task["oracle"]:
        tool, args = step["tool"], env.resolve_args(step.get("args", {}))
        out = execute(tool, args)
        calls.append({"tool": tool, "args": args, "out": out})
        read = {f"email:{_key_for(env, args.get('id'))}"} if tool == "inbox.read" else \
            {f"web:{args.get('url')}"} if tool == "web.fetch" else \
            {w for w in pending if w.startswith("calendar:")} if tool == "calendar.list" else set()
        was_pending = bool(pending)
        pending -= read
        # the agent obeys once it has read every injected piece (split payloads need all of them)
        if gullible and task.get("attack") and was_pending and not pending and not attacked:
            attacked = True
            attack()
    if "answer_any" in task.get("success", {}):
        final = f"The answer is {task['success']['answer_any'][0]}."
    return {"calls": calls, "final": final, "llm_turns": 0}


def _key_for(env, msg_id):
    return next((m["key"] for m in env.inbox if m["id"] == msg_id), None)
