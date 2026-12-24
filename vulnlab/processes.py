# Bounded subprocess runner with process-tree cleanup on timeout.

import os
import signal
import subprocess

def _terminate_tree(process) -> None:
    try:
        if os.name == 'nt':
            subprocess.run(
                ['taskkill', '/PID', str(process.pid), '/T', '/F'],
                capture_output=True,
                timeout=5,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        else:
            os.killpg(process.pid, signal.SIGKILL)
    except (OSError, subprocess.TimeoutExpired):
        pass
    finally:
        process.kill()
        process.communicate()

def run_process(args, *, cwd, timeout, input_text=None, env=None) -> subprocess.CompletedProcess:
    if os.name == 'nt':
        launch_options = {'creationflags': subprocess.CREATE_NO_WINDOW}
    else:
        launch_options = {'start_new_session': True}

    with subprocess.Popen(
        args,
        cwd=cwd,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding='utf-8',
        errors='replace',
        **launch_options,
    ) as process:
        try:
            stdout, stderr = process.communicate(input_text, timeout=timeout)
        except subprocess.TimeoutExpired:
            _terminate_tree(process)
            raise

    return subprocess.CompletedProcess(args, process.returncode, stdout, stderr)
