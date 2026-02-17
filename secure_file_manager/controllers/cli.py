from __future__ import annotations

import getpass
import shlex
from dataclasses import dataclass

from secure_file_manager.app import build_app
from secure_file_manager.security.paths import SecurityError
from secure_file_manager.services.abstract import Session


@dataclass(slots=True)
class CliState:
    session: Session | None = None


def _read_multiline(prompt: str) -> str:
    print(prompt)
    print("(finish with a single line: EOF)")
    lines: list[str] = []
    while True:
        line = input()
        if line == "EOF":
            break
        lines.append(line)
    return "\n".join(lines) + ("\n" if lines else "")


def _print_help() -> None:
    print(
        """
Commands:
  help
  register <username>
  login <username>
  logout

  list
  read <rel_path>
  write <rel_path> <text|json|xml>
  delete <rel_path>
  copy <src_rel> <dst_rel>
  move <src_rel> <dst_rel>

  system

  zip list <archive.zip>
  zip create <archive.zip> <src1> [src2 ...]
  zip extract <archive.zip> <dst_dir>

  activity [limit]
  exit

Notes:
  - All paths are relative to your sandbox directory inside SFM_ROOT_DIR.
  - Directory listing is only from DB records (no filesystem browsing).
"""
    )


def run_cli() -> None:
    app = build_app()
    state = CliState()

    print("Secure File Manager (safe sandboxed CLI). Type 'help' for commands.")
    while True:
        try:
            raw = input("sfm> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break

        if not raw:
            continue
        try:
            args = shlex.split(raw)
        except ValueError as exc:
            print(f"Parse error: {exc}")
            continue

        cmd = args[0].lower()

        try:
            if cmd in {"exit", "quit"}:
                break

            if cmd == "help":
                _print_help()
                continue

            if cmd == "register":
                if len(args) != 2:
                    print("Usage: register <username>")
                    continue
                password = getpass.getpass("Password: ")
                session = app.auth_service.register(args[1], password)
                state.session = session
                print(f"Registered and logged in as {session.username!r}.")
                continue

            if cmd == "login":
                if len(args) != 2:
                    print("Usage: login <username>")
                    continue
                password = getpass.getpass("Password: ")
                session = app.auth_service.login(args[1], password)
                state.session = session
                print(f"Logged in as {session.username!r}.")
                continue

            if cmd == "logout":
                state.session = None
                print("Logged out.")
                continue

            if state.session is None:
                print("You must login first.")
                continue

            if cmd == "list":
                items = app.file_service.list_files(state.session)
                if not items:
                    print("(empty)")
                else:
                    for rel_path, kind, size in items:
                        print(f"{rel_path}  [{kind}]  {size} bytes")
                continue

            if cmd == "read":
                if len(args) != 2:
                    print("Usage: read <rel_path>")
                    continue
                text = app.file_service.read_text(state.session, args[1])
                print(text, end="" if text.endswith("\n") else "\n")
                continue

            if cmd == "write":
                if len(args) != 3:
                    print("Usage: write <rel_path> <text|json|xml>")
                    continue
                rel_path = args[1]
                kind = args[2].lower()
                if kind not in {"text", "json", "xml"}:
                    print("kind must be one of: text, json, xml")
                    continue
                content = _read_multiline(f"Enter {kind} content for {rel_path!r}:")
                app.file_service.write_text(state.session, rel_path, content, kind)
                print("Saved.")
                continue

            if cmd == "delete":
                if len(args) != 2:
                    print("Usage: delete <rel_path>")
                    continue
                app.file_service.delete(state.session, args[1])
                print("Deleted.")
                continue

            if cmd == "copy":
                if len(args) != 3:
                    print("Usage: copy <src_rel> <dst_rel>")
                    continue
                app.file_service.copy(state.session, args[1], args[2])
                print("Copied.")
                continue

            if cmd == "move":
                if len(args) != 3:
                    print("Usage: move <src_rel> <dst_rel>")
                    continue
                app.file_service.move(state.session, args[1], args[2])
                print("Moved.")
                continue

            if cmd == "system":
                if len(args) != 1:
                    print("Usage: system")
                    continue
                report = app.system_service.get_system_report(state.session)
                plat = report.get("platform", {})
                mem = report.get("memory", {})
                disks = report.get("disks", [])

                print("Platform:")
                print(f"  system={plat.get('system')} release={plat.get('release')}")
                print(f"  python={plat.get('python')}")
                print("Memory:")
                print(f"  total={mem.get('total_h')} available={mem.get('available_h')}")
                print("Disks:")
                for d in disks:
                    print(
                        f"  {d.get('mount')}  kind={d.get('kind')} fs={d.get('fs_type')} "
                        f"total={d.get('total_h')} used={d.get('used_h')} free={d.get('free_h')}"
                    )
                continue

            if cmd == "zip":
                if len(args) < 3:
                    print("Usage: zip <list|create|extract> ...")
                    continue
                sub = args[1].lower()
                if sub == "list":
                    if len(args) != 3:
                        print("Usage: zip list <archive.zip>")
                        continue
                    entries = app.file_service.zip_list(state.session, args[2])
                    if not entries:
                        print("(empty zip)")
                    else:
                        for name, size, csize in entries:
                            print(f"{name}  {size} bytes (compressed {csize})")
                    continue
                if sub == "create":
                    if len(args) < 4:
                        print("Usage: zip create <archive.zip> <src1> [src2 ...]")
                        continue
                    app.file_service.zip_create(state.session, args[2], args[3:])
                    print("ZIP created.")
                    continue
                if sub == "extract":
                    if len(args) != 4:
                        print("Usage: zip extract <archive.zip> <dst_dir>")
                        continue
                    app.file_service.zip_extract(state.session, args[2], args[3])
                    print("Extracted.")
                    continue
                print("Unknown zip subcommand.")
                continue

            if cmd == "activity":
                limit = 20
                if len(args) == 2:
                    limit = int(args[1])
                if len(args) > 2:
                    print("Usage: activity [limit]")
                    continue
                rows = app.activity_repo.tail(state.session.user_id, limit)
                if not rows:
                    print("(no activity)")
                else:
                    for created_at, action, details in rows:
                        print(f"{created_at}  {action}  {details}")
                continue

            print("Unknown command. Type 'help'.")
        except SecurityError as exc:
            print(f"SECURITY: {exc}")
        except Exception as exc:
            print(f"ERROR: {exc}")

