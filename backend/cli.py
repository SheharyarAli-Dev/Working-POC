"""ASENT command line.

Local commands (no server): `init` writes a starter .asent/ for a project (and the Claude Code hook, see
`hook`); `hook claude-code` answers one Claude Code PreToolUse call (backend/cavr/agent_hook.py) and
`hook install|uninstall claude-code` writes or removes it in .claude/; `check` verifies changed dependency
files (backend/cavr/local_check.py) and exits 0 VERIFIED, 1 REJECTED or BLOCK, 2 UNRESOLVED; `gate` decides one change
(base -> head) of a git repository and exits 0 ACCEPT, 1 BLOCK, 2 REVIEW. With no arguments `gate`
gates the current repository: its top level, head HEAD, base its default branch (gate/defaults.py).
Every local command takes --json and then prints exactly one JSON document on stdout (for editors).
Server commands (`run`, `watch`, `dependency`, `replay`, `research`, `report --run`, `capabilities`) call the
same HTTP gateway the dashboard uses.
"""
import argparse
import json
import os
import shlex
import sys
import time
from pathlib import Path
import httpx
from backend.config import VERSION
from backend.integrations.research_loader import load as load_research

LOCAL_COMMANDS=('init','gate','report','doctor','dashboard','hook','check','guard','git-hooks','mcp')

def emit_json(value):
    print(json.dumps(value,indent=2,default=str))

def init_command(args):
    from backend.cavr.local_run import clean_git_environment
    from backend.project_config.starter import init_project
    clean_git_environment()  # git config is written below: only for the repository that was asked about
    try:report=init_project(Path(args.repository),force=args.force)
    except (FileExistsError,ValueError) as e:
        if args.json:emit_json({'error':str(e)})
        else:print(str(e),file=sys.stderr)
        return 2
    hook,hook_error=None,None
    if not args.no_agent_hook:  # the Claude Code hook, committed with .asent/ so every clone is checked
        from backend.cavr.agent_hook_install import HookInstallError,install
        try:hook=install(Path(args.repository))
        except HookInstallError as e:hook_error=str(e)
    guard,guard_error=None,None
    if not args.no_venv_guard:  # pip / uv / poetry of the project's virtual environment
        from backend.cavr.venv_guard import GuardError,install as install_guard
        try:guard=install_guard(Path(args.repository))
        except GuardError as e:guard_error=str(e)
    git_hooks,git_hooks_error=None,None
    if not args.no_git_hooks and is_top_level(args.repository):  # the pre-commit check; never overrides other hooks
        from backend.cavr.git_hooks import GitHooksError,install as install_git_hooks
        try:git_hooks=install_git_hooks(Path(args.repository))
        except GitHooksError as e:git_hooks_error=str(e)
    mcp,mcp_error=None,None
    if not args.no_mcp:  # `asent mcp` for Claude Code: .mcp.json and its approval
        from backend.cavr.agent_hook_install import HookInstallError
        from backend.cavr.mcp_config import install as install_mcp
        try:mcp=install_mcp(Path(args.repository))
        except HookInstallError as e:mcp_error=str(e)
    failed=2 if hook_error or guard_error or git_hooks_error or mcp_error else 0
    if args.json:
        emit_json({**report,'starter':True,'agent_hook':{'error':hook_error} if hook_error else hook,
                   'venv_guard':{'error':guard_error} if guard_error else guard,
                   'git_hooks':{'error':git_hooks_error} if git_hooks_error else git_hooks,
                   'mcp':{'error':mcp_error} if mcp_error else mcp})
        return failed
    for name in report['files']:print(name)
    if report['not_copied']:print('Not approved (not an exact pin): '+', '.join(report['not_copied']))
    print('Starter written. Review every file in .asent/, then remove "_starter" from .asent/config.json; until then every gate decision is REVIEW.')
    if hook_error:
        print(f'.asent/ was written, but the Claude Code hook was not installed: {hook_error} '
              'Fix that, then run `asent hook install claude-code`.',file=sys.stderr)
    if hook:print_hook(hook,'install')
    if guard_error:
        print(f'.asent/ was written, but the venv guard was not installed: {guard_error} '
              'Fix that, then run `asent guard install`.',file=sys.stderr)
    if guard:print_guard(guard,'install')
    if git_hooks_error:
        print(f'.asent/ was written, but the git pre-commit check was not installed: {git_hooks_error} '
              'Fix that, then run `asent git-hooks install`.',file=sys.stderr)
    if git_hooks:print_git_hooks(git_hooks)
    if mcp_error:
        print(f'.asent/ was written, but the MCP server was not configured: {mcp_error} '
              'Fix that, then run `asent mcp install`.',file=sys.stderr)
    if mcp:print_mcp(mcp)
    return failed

def print_mcp(result):
    if result['diff']:print(result['diff'],end='' if result['diff'].endswith('\n') else '\n')
    print('.mcp.json: '+('changed' if result['mcp_changed'] else 'unchanged'))
    print('.claude/settings.json: '+('changed' if result['settings_changed'] else 'unchanged'))

def mcp_command(args):
    if args.mcp_action is None:
        from backend.cavr.mcp_server import main as serve
        return serve()
    from backend.cavr.agent_hook_install import HookInstallError
    from backend.cavr.mcp_config import install,uninstall
    repository=Path(args.repository) if args.repository else repository_top()
    try:result=(install if args.mcp_action=='install' else uninstall)(repository,dry_run=args.dry_run)
    except HookInstallError as e:
        if args.json:emit_json({'error':str(e)})
        else:print(str(e),file=sys.stderr)
        return 2
    if args.json:emit_json(result)
    else:print_mcp(result)
    return 0

def is_top_level(path):
    from backend.gate.defaults import top_level
    root=Path(path).expanduser().resolve()
    top=top_level(root) if root.is_dir() else None
    return top is not None and top.resolve()==root

def print_git_hooks(result):
    for name,change in result['files'].items():print(f'{name}: {change}')
    if result['note']:print('note: '+result['note'])
    state=result['hooks_path']
    if state=='set':print('core.hooksPath: set to .githooks for this repository. Commit .githooks/ so clones have it too.')
    elif state=='kept-existing':
        print(f"core.hooksPath: not changed, because it would switch off other hooks ({result['existing']}).")
        print('To run the check, add this line to your existing pre-commit and pre-merge-commit hooks (executable files):')
        print('  '+result['line'])
    elif state=='other-hooks':
        print(f"core.hooksPath: not set, because git would then also run other hooks ({result['existing']}).")
        print('Read them first; to switch them on together with the check:')
        print('  '+result['line'])
    else:print(f'core.hooksPath: {state}')

def git_hooks_command(args):
    from backend.cavr import git_hooks
    from backend.cavr.local_run import clean_git_environment
    clean_git_environment()
    repository=Path(args.repository) if args.repository else Path.cwd()
    try:
        if args.git_hooks_action=='install':result=git_hooks.install(repository,auto=args.auto)
        else:result=git_hooks.uninstall(repository,keep_files=args.keep_files)
    except git_hooks.GitHooksError as e:
        if args.json:emit_json({'error':str(e)})
        else:print(str(e),file=sys.stderr)
        return 2
    if args.json:emit_json(result)
    else:print_git_hooks(result)
    return 0

def print_guard(result,action):
    if result['venv'] is None:
        print('venv guard: no virtual environment (.venv or venv) here'+
              ('; run `asent guard install` after creating one' if action=='install' else ''))
        return
    for name,state in result['files'].items():print(f'{name}: {state}')
    if action=='install':
        own=[name for name,state in result['files'].items() if state=='kept-foreign']
        print('venv guard: pip in this environment'+(' (and uv, poetry while it is activated)' if not own else '')+
              ' asks CAVR before it installs; VERIFIED installs are hash-pinned, everything else is blocked, also without asent.')
        if own:print('Not guarded, because the environment has its own: '+', '.join(own))

def guard_command(args):
    from backend.cavr import venv_guard
    if args.guard_action=='check':
        from backend.cavr.local_run import clean_git_environment
        clean_git_environment()
        return venv_guard.check(getattr(sys.stdin,'buffer',sys.stdin),sys.stdout)
    repository=Path(args.repository) if args.repository else repository_top()
    try:result=(venv_guard.install if args.guard_action=='install' else venv_guard.uninstall)(repository,args.venv)
    except venv_guard.GuardError as e:
        if args.json:emit_json({'error':str(e)})
        else:print(str(e),file=sys.stderr)
        return 2
    if args.json:emit_json(result)
    else:print_guard(result,args.guard_action)
    return 0

def repository_top():
    from backend.gate.defaults import top_level
    return top_level(Path.cwd()) or Path.cwd()

def print_hook(result,action):
    if result['diff']:print(result['diff'],end='' if result['diff'].endswith('\n') else '\n')
    print('.claude/settings.json: '+('changed' if result['settings_changed'] else 'unchanged')+
          (' (dry run: nothing written)' if result.get('dry_run') else ''))
    words={'write':'written','remove':'removed','unchanged':'unchanged','absent':'not there',
           'kept-modified':'kept (it was modified; remove it yourself)'}
    print('.claude/hooks/asent-check.sh: '+words.get(result['script_change'],result['script_change']))
    if action=='install':
        print('Claude Code hook: package installs the agent runs are checked by CAVR (fail-closed). Commit .claude/ '
              'with .asent/ so every clone is checked; installs stay blocked until .asent/ is reviewed and on the '
              'base branch.')

def hook_command(args):
    if args.hook_action=='claude-code':
        from backend.cavr import agent_hook
        from backend.cavr.local_run import clean_git_environment
        clean_git_environment()
        return agent_hook.main(getattr(sys.stdin,'buffer',sys.stdin),sys.stdout,sys.stderr)
    if args.hook_action=='codex-stop':
        from backend.integrations.codex_hook import stop
        return stop()
    if args.agent=='codex':
        from backend.integrations.codex_hook import configure
        repository=Path(args.repository) if args.repository else repository_top()
        try:result=configure(repository,install=args.hook_action=='install',dry_run=args.dry_run)
        except (ValueError,OSError,json.JSONDecodeError) as e:
            if args.json:emit_json({'error':str(e)})
            else:print(str(e),file=sys.stderr)
            return 2
        if args.json:emit_json(result)
        else:print(f"Codex Stop hook {'installed' if args.hook_action=='install' else 'removed'}: {result['path']}" + (' (dry run)' if args.dry_run else ''))
        return 0
    from backend.cavr.agent_hook_install import HookInstallError,install,uninstall
    repository=Path(args.repository) if args.repository else repository_top()
    try:result=(install if args.hook_action=='install' else uninstall)(repository,dry_run=args.dry_run)
    except HookInstallError as e:
        if args.json:emit_json({'error':str(e)})
        else:print(str(e),file=sys.stderr)
        return 2
    result['dry_run']=args.dry_run
    if args.json:emit_json(result)
    else:print_hook(result,args.hook_action)
    return 0

def gate_command(args):
    from backend.gate.defaults import default_base,top_level
    from backend.gate.runner import run_gate
    repository,output_dir=args.repository,args.output_dir
    if repository is None:  # the current repository; its top level, so `asent gate` works from any subfolder
        repository=str(top_level(Path.cwd()) or Path.cwd())
        output_dir=output_dir or repository
    output_dir=output_dir or '.'
    base,how=(args.base,'--base') if args.base is not None else default_base(repository)
    code,report=run_gate(repository,base,args.head,output_dir,args.data_dir,args.keep_workdir,
                         runtime_dir=args.runtime_dir)
    if args.json:emit_json(report);return code
    print(f"Gated {report['repository']}: base {base or 'none found'} ({how or 'no default branch'}) -> head {args.head}")
    print(f"ASENT gate: {report['decision']} (exit {code}); report: {Path(output_dir)/'asent-report.json'}; summary: {Path(output_dir)/'asent-summary.md'}")
    for reason in report['reasons'][:20]:print('  - '+reason)
    if report.get('data_dir'):print('Work directory kept: '+report['data_dir'])
    return code

def doctor_command(args):
    from backend.commands import doctor
    result=doctor.run_checks()
    if args.json:emit_json(result)
    else:print(doctor.render(result),end='')
    return 0 if result['ready'] else 1

def report_command(args):
    from backend.commands import report as local_report
    def fail(message):
        if args.json:emit_json({'error':message})
        else:print(message,file=sys.stderr)
        return 2
    if args.legacy_run is not None:
        return fail(f"`asent report RUN_ID` is now `asent report --run {args.legacy_run}` (a run report from the server). "
                    "`asent report` with no argument prints the last asent-report.json; --file PATH picks another one.")
    path=Path(args.file) if args.file else local_report.default_path()
    try:report=local_report.load(path)
    except local_report.ReportError as e:return fail(str(e))
    if args.json:emit_json(report)
    else:print(local_report.render(report,path),end='')
    return 0

def check_command(args):
    from backend.cavr.local_check import check,render
    from backend.cavr.local_run import clean_git_environment
    clean_git_environment(keep_index=args.staged)
    out=sys.stdout  # a late check thread may still have stdout redirected
    report=check(Path(args.repository) if args.repository else Path.cwd(),args.files or None,staged=args.staged)
    print(json.dumps(report,indent=2,default=str)+'\n' if args.json else render(report),end='',file=out)
    return report['exit_code']

def dashboard_port(text):
    from backend.commands.dashboard import port_type
    return port_type(text)

def dashboard_command(args):
    from backend.commands import dashboard
    if not dashboard.port_free(args.port):
        message=f"port {args.port} on {dashboard.HOST} is already in use (another dashboard?); choose one with --port"
        if args.json:emit_json({'error':message})
        else:print(message,file=sys.stderr)
        return 2
    about=dashboard.info(args.port)
    if args.json:print(json.dumps(about),flush=True)
    else:
        print(f"ASENT dashboard: {about['url']} (this machine only; Ctrl+C stops it). Data: {about['data_dir']}")
        if not about['ui_bundled']:
            print(f"This install has no dashboard UI, so it serves the API only at {about['api']} (see `asent doctor`).")
    dashboard.serve(args.port)
    return 0

def main(argv=None):
    parser=argparse.ArgumentParser(prog='asent',description='ASENT assurance gate. Local: init, gate, report, doctor, dashboard, hook, check. Server commands need scripts/start.sh (or asent dashboard) first.')
    parser.add_argument('--url',default=os.environ.get('ASENT_URL','http://127.0.0.1:8000'))
    parser.add_argument('--version',action='store_true',help='print the ASENT version and exit')
    parser.add_argument('--json',dest='json_top',action='store_true',help='with --version: print it as JSON')
    json_flag=argparse.ArgumentParser(add_help=False)
    json_flag.add_argument('--json',action='store_true',help='print one JSON document on stdout instead of text')
    sub=parser.add_subparsers(dest='action')
    for action in ('run','watch'):
        p=sub.add_parser(action);p.add_argument('--scenario',default='safe');p.add_argument('--repository');p.add_argument('--repair',action='store_true');p.add_argument('--wait',action='store_true');p.add_argument('--srs');p.add_argument('--plan')
    p=sub.add_parser('dependency');p.add_argument('--run',required=True);p.add_argument('command',nargs=argparse.REMAINDER)
    p=sub.add_parser('replay');p.add_argument('bundle');p.add_argument('--wait',action='store_true');p.add_argument('--repair',action='store_true')
    p=sub.add_parser('research');p.add_argument('manifest');p.add_argument('--opt-in',action='store_true');p.add_argument('--wait',action='store_true')
    p=sub.add_parser('report',parents=[json_flag],help='print the last asent-report.json; --run ID reads a run report from the server')
    p.add_argument('legacy_run',nargs='?',help=argparse.SUPPRESS)  # the old `report RUN_ID`: refused with the new form
    p.add_argument('--file',help='report file (default: asent-report.json at the repository top level, else here)')
    p.add_argument('--run',help='dashboard run id: read its report from the server (needs scripts/start.sh or asent dashboard)')
    p.add_argument('--output',help='with --run: write the server report to this file')
    sub.add_parser('doctor',parents=[json_flag],help='check Python, git, Docker and the images; prints fixes, changes nothing')
    p=sub.add_parser('dashboard',parents=[json_flag],help='start the dashboard on 127.0.0.1 (this machine only)')
    p.add_argument('--port',type=dashboard_port,default=8000,help='port on 127.0.0.1 (default 8000)')
    sub.add_parser('capabilities')
    p=sub.add_parser('init',parents=[json_flag],help='write a starter .asent/ (refused by the gate until reviewed) and the Claude Code hook');p.add_argument('--repository',default='.');p.add_argument('--force',action='store_true')
    p.add_argument('--no-agent-hook',action='store_true',help='do not write the Claude Code hook into .claude/')
    p.add_argument('--no-mcp',action='store_true',help='do not write .mcp.json or enable the server in .claude/settings.json')
    p.add_argument('--no-git-hooks',action='store_true',help='do not write .githooks/pre-commit or set core.hooksPath')
    p.add_argument('--no-venv-guard',action='store_true',help='do not write the pip / uv / poetry guard into the project venv')
    p=sub.add_parser('mcp',help='an MCP server on stdin/stdout with one tool, check_package(name, version); `mcp install`, `mcp uninstall` (.mcp.json)')
    actions=p.add_subparsers(dest='mcp_action')
    for name in ('install','uninstall'):
        q=actions.add_parser(name,parents=[json_flag],help=f'{name} the server in .mcp.json and .claude/settings.json')
        q.add_argument('--repository',help='project top level (default: the git repository containing the current folder)')
        q.add_argument('--dry-run',action='store_true',help='show the diff, write nothing')
    p=sub.add_parser('git-hooks',help='the git pre-commit check of staged dependency files: `git-hooks install`, `git-hooks uninstall`')
    actions=p.add_subparsers(dest='git_hooks_action',required=True)
    q=actions.add_parser('install',parents=[json_flag],help='write .githooks/pre-commit; set core.hooksPath unless other hooks exist')
    q.add_argument('--repository',help='a folder inside the repository (default: the current folder)')
    q.add_argument('--auto',action='store_true',help="(the editor) write no file; connect only a .githooks that is exactly asent's")
    q=actions.add_parser('uninstall',parents=[json_flag],help='unset core.hooksPath when it is ours; remove an unmodified pre-commit')
    q.add_argument('--repository',help='a folder inside the repository (default: the current folder)')
    q.add_argument('--keep-files',action='store_true',help='keep .githooks/ and do not connect it automatically again')
    p=sub.add_parser('guard',help="the project venv's pip / uv / poetry guard: `guard install`, `guard uninstall`")
    guards=p.add_subparsers(dest='guard_action',required=True)
    guards.add_parser('check',help='(run by the guard) answer one command read as JSON on stdin')
    for name in ('install','uninstall'):
        q=guards.add_parser(name,parents=[json_flag],help=f'{name} the guard in .venv (else venv) of the repository')
        q.add_argument('--repository',help='project top level (default: the git repository containing the current folder)')
        q.add_argument('--venv',help='the virtual environment, inside the project')
    p=sub.add_parser('check',parents=[json_flag],help='verify changed dependency files with CAVR and the base policy; exit 0 VERIFIED, 1 REJECTED/BLOCK, 2 UNRESOLVED')
    p.add_argument('files',nargs='*',help='dependency files (default: every one that differs from the remote base)')
    p.add_argument('--staged',action='store_true',help='check what is staged for commit (HEAD -> index)')
    p.add_argument('--repository',help='a folder inside the repository (default: the current folder)')
    p=sub.add_parser('hook',help='agent lifecycle hooks: Claude Code package checks and Codex shared-gate checks')
    hooks=p.add_subparsers(dest='hook_action',required=True)
    hooks.add_parser('claude-code',help='answer one PreToolUse call read on stdin: exit 0 allow, 2 block (reason on stderr)')
    hooks.add_parser('codex-stop',help='run the shared ASENT gate at Codex Stop; read the hook event JSON from stdin')
    for name in ('install','uninstall'):
        q=hooks.add_parser(name,parents=[json_flag],help=f'{name} an agent hook in the repository')
        q.add_argument('agent',choices=['claude-code','codex'],**({'nargs':'?','default':'claude-code'} if name=='uninstall' else {}))
        q.add_argument('--repository',help='project top level (default: the git repository containing the current folder)')
        q.add_argument('--dry-run',action='store_true',help='show the diff, write nothing')
    p=sub.add_parser('gate',parents=[json_flag],help='decide base..head of a git repository without a server; exit 0 ACCEPT, 1 BLOCK, 2 REVIEW')
    p.add_argument('--repository',help='git repository top level (default: the repository containing the current folder)')
    p.add_argument('--base',help="base commit (default: origin/HEAD, else branch main, else master; none -> REVIEW)")
    p.add_argument('--head',default='HEAD',help='head commit (default: HEAD); WORKTREE snapshots staged, unstaged and non-ignored untracked files without changing the index')
    p.add_argument('--output-dir',help='where to write asent-report.json and asent-summary.md (default: the repository top level when --repository is not given, else the current folder)')
    storage=p.add_mutually_exclusive_group()
    storage.add_argument('--data-dir',help='keep and reuse run data (verdict cache) here')
    storage.add_argument('--runtime-dir',help='persist this run directly in the configured ASENT runtime directory (the same store as the dashboard API)')
    p.add_argument('--keep-workdir',action='store_true',help='do not delete the temporary work directory')
    args=parser.parse_args(argv)
    if args.version:
        if args.json_top or getattr(args,'json',False):emit_json({'name':'asent','version':VERSION})
        else:print(f'asent {VERSION}')
        return 0
    if args.action is None:parser.error('a command is required (asent --help lists them)')
    if args.action=='init':return init_command(args)
    if args.action=='gate':return gate_command(args)
    if args.action=='doctor':return doctor_command(args)
    if args.action=='dashboard':return dashboard_command(args)
    if args.action=='hook':return hook_command(args)
    if args.action=='check':return check_command(args)
    if args.action=='guard':return guard_command(args)
    if args.action=='git-hooks':return git_hooks_command(args)
    if args.action=='mcp':return mcp_command(args)
    if args.action=='report' and (args.run is None or args.legacy_run is not None):return report_command(args)
    with httpx.Client(base_url=args.url,timeout=180,trust_env=False) as client:
        def call(method,path,body=None):
            r=client.request(method,'/api'+path,json=body);r.raise_for_status();return r.json()
        if args.action in ('run','watch'):
            body={'scenario':args.scenario,'repository':str(Path(args.repository).resolve()) if args.repository else None,'mode':'watch' if args.action=='watch' else 'manual','auto_repair':args.repair}
            for key in ('srs','plan'):
                if getattr(args,key):body[key]=Path(getattr(args,key)).read_text()
            result=call('POST','/runs',body)
        elif args.action=='dependency':
            command=args.command[1:] if args.command[:1]==['--'] else args.command
            result=call('POST','/runs/'+args.run+'/dependency',{'command':shlex.join(command)})
            print(json.dumps(result,indent=2));return 0 if result['allowed'] else 3
        elif args.action=='replay':result=call('POST','/replay',{'bundle':str(Path(args.bundle).resolve()),'auto_repair':args.repair})
        elif args.action=='research':result=call('POST','/runs',load_research(args.manifest,args.opt_in))
        elif args.action=='report':
            result=call('GET','/runs/'+args.run+'/report')
            if args.output:Path(args.output).write_text(json.dumps(result,indent=2));print(args.output);return 0
        else:result=call('GET','/capabilities')
        if getattr(args,'wait',False):
            rid=result['run_id'];deadline=time.monotonic()+300
            while result['lifecycle'] not in ('COMPLETE','ERROR','INTERRUPTED') and time.monotonic()<deadline:
                time.sleep(.5);result=call('GET','/runs/'+rid)
            if result['lifecycle'] not in ('COMPLETE','ERROR','INTERRUPTED'):raise TimeoutError('Run remains active; inspect dashboard')
        print(json.dumps(result,indent=2))
    return 0

def entry():
    """The installed `asent` command (pyproject.toml [project.scripts]); same as `python -m backend.cli`."""
    try:raise SystemExit(main())
    except (httpx.HTTPError,ValueError,FileNotFoundError,TimeoutError) as e:print(str(e),file=sys.stderr);raise SystemExit(2)

if __name__=='__main__':entry()
