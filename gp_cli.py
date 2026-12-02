"""Interactive GlobalProtect launcher; credentials stay in the terminal/browser."""
import re
import subprocess
import sys

_GATEWAY_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._()/:+-]{0,127}')


def connect_command(portal, gateway='', hip=False, no_dtls=False, force_dpd=0):
    if not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(?::[0-9]{1,5})?', portal):
        raise ValueError('Enter a portal hostname, optionally followed by :port (no URL).')
    gateway = '' if gateway is None else gateway
    if not isinstance(gateway, str):
        raise ValueError('Gateway must be text.')
    gateway = gateway.strip()
    if len(gateway) > 128 or (gateway and not _GATEWAY_RE.fullmatch(gateway)):
        raise ValueError('Enter a gateway hostname without a leading dash or shell characters.')
    if not isinstance(hip, bool) or not isinstance(no_dtls, bool):
        raise ValueError('HIP and DTLS options must be booleans.')
    if isinstance(force_dpd, bool) or not isinstance(force_dpd, int) or (force_dpd != 0 and not 10 <= force_dpd <= 3600):
        raise ValueError('Force DPD must be 0 (off) or between 10 and 3600 seconds.')
    command = ['/usr/bin/sudo', '--', '/usr/bin/gpclient', 'connect', '--browser=default']
    command += ['--gateway', gateway] if gateway else ['--auto-gateway']
    if hip:
        command.append('--hip')
    if no_dtls:
        command.append('--no-dtls')
    if force_dpd:
        command += ['--force-dpd', str(force_dpd)]
    command.append(portal)
    return command


def _pause_before_close():
    if not sys.stdin.isatty():
        return
    try:
        input('Press Enter to close...')
    except (EOFError, KeyboardInterrupt):
        pass


def main():
    print('GlobalProtect: use Ctrl+C to disconnect. The widget does not track this tunnel.')
    try:
        portal = input('Portal hostname: ').strip()
        command = connect_command(portal)
        code = subprocess.call(command)
        print('GlobalProtect exited with status', code)
    except (EOFError, KeyboardInterrupt):
        return 1
    except (ValueError, OSError) as error:
        print(error, file=sys.stderr)
        _pause_before_close()
        return 1
    if code != 0:
        _pause_before_close()
    return code


if __name__ == '__main__':
    sys.exit(main())
