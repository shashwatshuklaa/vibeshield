import { spawnSync } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../../../..');
const FIREWALL_DIR = path.join(REPO_ROOT, 'deploy/oci/firewall');
const IPTABLES_SCRIPT = path.join(FIREWALL_DIR, 'apply-vm1-iptables.sh');
const NFTABLES_SCRIPT = path.join(FIREWALL_DIR, 'apply-vm1-nftables.sh');
const IPTABLES_SERVICE = path.join(
  FIREWALL_DIR,
  'vibeshield-vm1-firewall-iptables.service.example'
);
const NFTABLES_SERVICE = path.join(
  FIREWALL_DIR,
  'vibeshield-vm1-firewall-nftables.service.example'
);

const tempDirs: string[] = [];

function createMockBinDir(options: {
  driver?: string;
  dockerExitCode?: number;
  includeDocker?: boolean;
}): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'vs-fw-bin-'));
  tempDirs.push(dir);
  if (options.includeDocker === false) {
    // Isolate PATH from /usr/bin and /bin (which symlink to /usr/bin on Debian/Ubuntu) so real docker is hidden.
    for (const tool of ['cat', 'awk', 'grep', 'sort', 'sed']) {
      const target = `/usr/bin/${tool}`;
      if (existsSync(target)) {
        symlinkSync(target, path.join(dir, tool));
      }
    }
  } else {
    const exitCode = options.dockerExitCode ?? 0;
    const driver = options.driver ?? '';
    const dockerStub = `#!/usr/bin/env bash
if [[ "$1" == "info" ]]; then
  printf '%s\\n' ${JSON.stringify(driver)}
  exit ${exitCode}
fi
exit 0
`;
    const dockerPath = path.join(dir, 'docker');
    writeFileSync(dockerPath, dockerStub);
    chmodSync(dockerPath, 0o755);
  }
  return dir;
}

function runFirewallScript(
  scriptPath: string,
  args: string[],
  pathEnv: string
): { status: number | null; stdout: string; stderr: string } {
  const res = spawnSync('/bin/bash', [scriptPath, ...args], {
    cwd: REPO_ROOT,
    env: {
      PATH: pathEnv,
      HOME: process.env.HOME || '/tmp',
    },
    encoding: 'utf8',
  });
  return {
    status: res.status,
    stdout: res.stdout || '',
    stderr: res.stderr || '',
  };
}

function canRunIsolatedKernelNetns(): boolean {
  const probe = spawnSync(
    'unshare',
    [
      '-Urn',
      'bash',
      '-c',
      'PATH="$PATH:/usr/sbin:/sbin"; command -v iptables >/dev/null && command -v nft >/dev/null && command -v nsenter >/dev/null && sysctl -w net.ipv4.ip_forward=1 >/dev/null',
    ],
    { encoding: 'utf8' }
  );
  return probe.status === 0;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('OCI VM1 firewall scripts & systemd backend templates', () => {
  it('validates systemd unit templates strictly invoke only their matching backend script', () => {
    const iptUnit = readFileSync(IPTABLES_SERVICE, 'utf8');
    const nftUnit = readFileSync(NFTABLES_SERVICE, 'utf8');

    expect(iptUnit).toContain('apply-vm1-iptables.sh');
    expect(iptUnit).toContain('--confirm-backend iptables');
    expect(iptUnit).toContain(
      'ExecStop=<REPO_DIR>/deploy/oci/firewall/apply-vm1-iptables.sh --remove'
    );
    expect(iptUnit).toContain('After=docker.service');
    expect(iptUnit).toContain('Requires=docker.service');
    expect(iptUnit).not.toContain('ExecStart=<REPO_DIR>/deploy/oci/firewall/apply-vm1-nftables.sh');

    expect(nftUnit).toContain('apply-vm1-nftables.sh');
    expect(nftUnit).toContain('--confirm-backend nftables');
    expect(nftUnit).toContain(
      'ExecStop=<REPO_DIR>/deploy/oci/firewall/apply-vm1-nftables.sh --remove'
    );
    expect(nftUnit).toContain('After=docker.service');
    expect(nftUnit).toContain('Requires=docker.service');
    expect(nftUnit).not.toContain('ExecStart=<REPO_DIR>/deploy/oci/firewall/apply-vm1-iptables.sh');
  });

  it('rejects malformed IPv4 addresses such as 999.999.1.1 and leading zeroes', () => {
    const binDir = createMockBinDir({ driver: 'iptables' });
    const envPath = `${binDir}:/usr/bin:/bin`;

    for (const badIp of ['999.999.1.1', '256.0.0.1', '10.0.01.5', 'not-an-ip']) {
      const iptRes = runFirewallScript(
        IPTABLES_SCRIPT,
        ['--iface', 'ens3', '--vm1-ip', badIp, '--vm2-ip', '10.0.1.11', '--dry-run'],
        envPath
      );
      expect(iptRes.status).toBe(2);
      expect(iptRes.stderr).toContain('must be valid IPv4 addresses');

      const nftRes = runFirewallScript(
        NFTABLES_SCRIPT,
        ['--iface', 'ens3', '--vm1-ip', '10.0.1.10', '--vm2-ip', badIp, '--dry-run'],
        envPath
      );
      expect(nftRes.status).toBe(2);
      expect(nftRes.stderr).toContain('must be valid IPv4 addresses');
    }
  });

  it('fails closed when Docker is missing, errored, empty, or reports mismatched backend', () => {
    const noDockerPath = createMockBinDir({ includeDocker: false });
    const failDockerPath = createMockBinDir({ dockerExitCode: 1, driver: '' });
    const emptyDockerPath = createMockBinDir({ driver: '' });
    const nftDockerPath = createMockBinDir({ driver: 'nftables' });
    const iptDockerPath = createMockBinDir({ driver: 'iptables' });

    for (const [label, pathEnv, errMatch] of [
      ['missing docker', noDockerPath, 'unavailable:docker-cli-missing'],
      ['docker info failed', `${failDockerPath}:/usr/bin:/bin`, 'unavailable:docker-info-failed'],
      ['empty backend', `${emptyDockerPath}:/usr/bin:/bin`, 'unknown:empty-driver'],
      [
        'nftables mismatch on iptables script',
        `${nftDockerPath}:/usr/bin:/bin`,
        "FirewallBackend.Driver='nftables'",
      ],
    ] as const) {
      const res = runFirewallScript(
        IPTABLES_SCRIPT,
        ['--iface', 'ens3', '--vm1-ip', '10.0.1.10', '--vm2-ip', '10.0.1.11', '--dry-run'],
        pathEnv
      );
      expect(res.status, label).toBe(1);
      expect(res.stderr, label).toContain(errMatch);
    }

    // Host iptables driver (including iptables-nft wrappers) must fail closed on native nftables script
    const mismatchNft = runFirewallScript(
      NFTABLES_SCRIPT,
      ['--iface', 'ens3', '--vm1-ip', '10.0.1.10', '--vm2-ip', '10.0.1.11', '--dry-run'],
      `${iptDockerPath}:/usr/bin:/bin`
    );
    expect(mismatchNft.status).toBe(1);
    expect(mismatchNft.stderr).toContain("FirewallBackend.Driver='iptables'");

    // --override-backend works ONLY for --dry-run inspection and clearly prints override notice
    const dryOverride = runFirewallScript(
      NFTABLES_SCRIPT,
      [
        '--iface',
        'ens3',
        '--vm1-ip',
        '10.0.1.10',
        '--vm2-ip',
        '10.0.1.11',
        '--dry-run',
        '--override-backend',
      ],
      `${failDockerPath}:/usr/bin:/bin`
    );
    expect(dryOverride.status).toBe(0);
    expect(dryOverride.stdout).toContain('EXPLICIT OVERRIDE (--override-backend)');

    // --override-backend MUST be rejected when not --dry-run
    const liveOverride = runFirewallScript(
      IPTABLES_SCRIPT,
      [
        '--iface',
        'ens3',
        '--vm1-ip',
        '10.0.1.10',
        '--vm2-ip',
        '10.0.1.11',
        '--confirm-backend',
        'iptables',
        '--override-backend',
      ],
      `${iptDockerPath}:/usr/bin:/bin`
    );
    expect(liveOverride.status).toBe(2);
    expect(liveOverride.stderr).toContain('--override-backend is permitted only with --dry-run');
  });

  it('orders protected ports before RELATED,ESTABLISHED in dry-run output for both backends', () => {
    const iptBin = createMockBinDir({ driver: 'iptables' });
    const iptDry = runFirewallScript(
      IPTABLES_SCRIPT,
      ['--iface', 'ens3', '--vm1-ip', '10.0.1.10', '--vm2-ip', '10.0.1.11', '--dry-run'],
      `${iptBin}:/usr/bin:/bin`
    );
    expect(iptDry.status).toBe(0);
    expect(iptDry.stdout).toContain("Detected Docker FirewallBackend.Driver='iptables'");

    // Reverse-insert at index 1 means RELATED,ESTABLISHED must be inserted FIRST (so it sits LAST top-to-bottom)
    const estInsertIdx = iptDry.stdout.indexOf('--ctstate RELATED\\,ESTABLISHED');
    const port4001DropIdx = iptDry.stdout.indexOf('--ctorigdstport 4001');
    const port27017DropIdx = iptDry.stdout.indexOf('--ctorigdstport 27017');
    expect(estInsertIdx).toBeGreaterThan(-1);
    expect(estInsertIdx).toBeLessThan(port4001DropIdx);
    expect(port4001DropIdx).toBeLessThan(port27017DropIdx);

    const nftBin = createMockBinDir({ driver: 'nftables' });
    const nftDry = runFirewallScript(
      NFTABLES_SCRIPT,
      ['--iface', 'ens3', '--vm1-ip', '10.0.1.10', '--vm2-ip', '10.0.1.11', '--dry-run'],
      `${nftBin}:/usr/bin:/bin`
    );
    expect(nftDry.status).toBe(0);
    expect(nftDry.stdout).toContain("Detected Docker FirewallBackend.Driver='nftables'");

    const allowIdx = nftDry.stdout.indexOf('ip saddr 10.0.1.11 counter return');
    const dropIdx = nftDry.stdout.indexOf(
      'ct original proto-dst { 27017, 6379, 4001 } counter drop'
    );
    const nftEstIdx = nftDry.stdout.indexOf('ct state established,related return');
    expect(allowIdx).toBeGreaterThan(-1);
    expect(allowIdx).toBeLessThan(dropIdx);
    expect(dropIdx).toBeLessThan(nftEstIdx);
  });

  it.skipIf(!canRunIsolatedKernelNetns())(
    'enforces identical NEW, pre-existing ESTABLISHED, REPLY, unrelated Docker, idempotency, and rollback behavior in isolated kernel netns for both backends',
    () => {
      const workDir = mkdtempSync(path.join(tmpdir(), 'vs-kernel-netns-'));
      tempDirs.push(workDir);

      // Node helper inside child netns: echoes messages (server) or tests pre-established / new connections (client)
      const netnsHarnessJs = `
const net = require('node:net');
const fs = require('node:fs');
const mode = process.argv[2];
const isVm2 = process.argv[5] === 'vm2';

if (mode === 'server') {
  const readyFile = process.argv[3];
  const ports = [27017, 6379, 4001, 8080];
  let open = 0;
  for (const port of ports) {
    const srv = net.createServer((sock) => {
      sock.on('error', () => {});
      sock.on('data', (buf) => sock.write(buf));
    });
    srv.listen(port, '172.18.0.2', () => {
      open += 1;
      if (open === ports.length) {
        fs.writeFileSync(readyFile, 'READY');
      }
    });
  }
} else if (mode === 'hold-clients') {
  const ctrlFile = process.argv[3];
  const specs = JSON.parse(process.argv[4]); // [{ port, label }]
  const sockets = new Map();

  function pingSocket(sock, payload, timeoutMs = 450) {
    return new Promise((resolve) => {
      let done = false;
      const timer = setTimeout(() => {
        if (!done) {
          done = true;
          sock.removeAllListeners('data');
          resolve({ ok: false, reason: 'timeout' });
        }
      }, timeoutMs);
      const onData = (buf) => {
        if (!done) {
          done = true;
          clearTimeout(timer);
          sock.removeListener('data', onData);
          resolve({ ok: buf.toString() === payload, data: buf.toString() });
        }
      };
      sock.on('data', onData);
      sock.write(payload);
    });
  }

  function newConn(host, port, payload, timeoutMs = 450) {
    return new Promise((resolve) => {
      const sock = net.createConnection({ host, port });
      let done = false;
      const timer = setTimeout(() => {
        if (!done) {
          done = true;
          sock.destroy();
          resolve({ ok: false, reason: 'timeout' });
        }
      }, timeoutMs);
      sock.on('connect', () => sock.write(payload));
      sock.on('data', (buf) => {
        if (!done) {
          done = true;
          clearTimeout(timer);
          sock.destroy();
          resolve({ ok: buf.toString() === payload, data: buf.toString() });
        }
      });
      sock.on('error', (err) => {
        if (!done) {
          done = true;
          clearTimeout(timer);
          resolve({ ok: false, reason: err.code || err.message });
        }
      });
    });
  }

  Promise.all(specs.map((s) => new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: '10.0.1.10', port: s.port }, async () => {
      const pre = await pingSocket(sock, 'pre-' + s.label, 1000);
      if (!pre.ok) return reject(new Error('pre-ping failed for ' + s.label));
      sockets.set(s.label, sock);
      resolve();
    });
    sock.on('error', reject);
  }))).then(() => {
    fs.writeFileSync(ctrlFile + '.ready', 'PRE_ESTABLISHED_OK');
    const poll = setInterval(async () => {
      if (!fs.existsSync(ctrlFile + '.run')) return;
      clearInterval(poll);
      const out = {};
      for (const s of specs) {
        out['est_' + s.label] = await pingSocket(sockets.get(s.label), 'post-' + s.label, s.port === 8080 || s.allow ? 2000 : 350);
      }
      for (const port of [27017, 6379, 4001, 8080]) {
        const isAllow = isVm2 || port === 8080;
        out['new_' + port] = await newConn('10.0.1.10', port, 'new-' + port, isAllow ? 2000 : 350);
      }
      fs.writeFileSync(ctrlFile + '.result', JSON.stringify(out));
      for (const sock of sockets.values()) sock.destroy();
      process.exit(0);
    }, 30);
  }).catch((e) => {
    fs.writeFileSync(ctrlFile + '.err', String(e));
    process.exit(1);
  });
}
`;
      writeFileSync(path.join(workDir, 'harness.cjs'), netnsHarnessJs);

      const iptMockBin = createMockBinDir({ driver: 'iptables' });
      const nftMockBin = createMockBinDir({ driver: 'nftables' });

      const kernelScript = `
set -euo pipefail
export PATH="${workDir}/active-bin:/usr/sbin:/sbin:/usr/bin:/bin:$(dirname "${process.execPath}")"
mkdir -p "${workDir}/active-bin"

# 1. Create isolated child network namespaces for container, authorized VM2, and unauthorized host
unshare -n sleep 60 </dev/null >/dev/null 2>&1 & P_CONT=$!
unshare -n sleep 60 </dev/null >/dev/null 2>&1 & P_VM2=$!
unshare -n sleep 60 </dev/null >/dev/null 2>&1 & P_UNAUTH=$!
P_SRV=""
cleanup() {
  for p in "$P_SRV" "$P_CONT" "$P_VM2" "$P_UNAUTH"; do
    [[ -n "$p" ]] && kill "$p" 2>/dev/null || true
  done
}
trap cleanup EXIT
sleep 0.2

sysctl -w net.ipv4.ip_forward=1 >/dev/null

# Router <-> Container (simulates br_vs bridge: 172.18.0.1 <-> 172.18.0.2)
ip link add br_vs type veth peer name c_eth0
ip link set c_eth0 netns "$P_CONT"
ip addr add 172.18.0.1/24 dev br_vs
ip link set br_vs up
nsenter -n -t "$P_CONT" ip addr add 172.18.0.2/24 dev c_eth0
nsenter -n -t "$P_CONT" ip link set lo up
nsenter -n -t "$P_CONT" ip link set c_eth0 up
nsenter -n -t "$P_CONT" ip route add default via 172.18.0.1

# Router <-> VM2 & Unauth VCN NIC (ens3 via Linux bridge br_ens3 in router netns)
ip link add name ens3 type bridge
ip addr add 10.0.1.10/24 dev ens3
ip link set ens3 up

ip link add v_vm2_r type veth peer name v_vm2
ip link set v_vm2_r master ens3
ip link set v_vm2_r up
ip link set v_vm2 netns "$P_VM2"
nsenter -n -t "$P_VM2" ip addr add 10.0.1.11/24 dev v_vm2
nsenter -n -t "$P_VM2" ip link set lo up
nsenter -n -t "$P_VM2" ip link set v_vm2 up

ip link add v_unauth_r type veth peer name v_unauth
ip link set v_unauth_r master ens3
ip link set v_unauth_r up
ip link set v_unauth netns "$P_UNAUTH"
nsenter -n -t "$P_UNAUTH" ip addr add 10.0.1.99/24 dev v_unauth
nsenter -n -t "$P_UNAUTH" ip link set lo up
nsenter -n -t "$P_UNAUTH" ip link set v_unauth up

# Docker-style PREROUTING DNAT 10.0.1.10:{27017,6379,4001,8080} -> 172.18.0.2
for p in 27017 6379 4001 8080; do
  iptables -t nat -A PREROUTING -i ens3 -d 10.0.1.10 -p tcp --dport "$p" -j DNAT --to-destination 172.18.0.2:"$p"
done
iptables -t nat -A POSTROUTING -o ens3 -j MASQUERADE

# Docker-style DOCKER-USER chain with a pre-existing unrelated user rule at index 1
iptables -N DOCKER-USER
iptables -A DOCKER-USER -d 198.51.100.250/32 -j DROP -m comment --comment custom-user-keep
iptables -A DOCKER-USER -j RETURN
iptables -I FORWARD 1 -j DOCKER-USER

# Start TCP echo servers inside container namespace
nsenter -n -t "$P_CONT" "${process.execPath}" "${workDir}/harness.cjs" server "${workDir}/srv.ready" </dev/null >"${workDir}/srv.log" 2>&1 &
P_SRV=$!
for _ in $(seq 1 50); do [[ -f "${workDir}/srv.ready" ]] && break; sleep 0.05; done
test -f "${workDir}/srv.ready"

run_round() {
  local backend="$1"
  local script="$2"
  local mock_docker="$3"
  cp "$mock_docker/docker" "${workDir}/active-bin/docker"
  chmod +x "${workDir}/active-bin/docker"

  rm -f \
    "${workDir}/vm2.ready" "${workDir}/vm2.run" "${workDir}/vm2.result" "${workDir}/vm2.err" \
    "${workDir}/unauth.ready" "${workDir}/unauth.run" "${workDir}/unauth.result" "${workDir}/unauth.err"
  nsenter -n -t "$P_VM2" "${process.execPath}" "${workDir}/harness.cjs" hold-clients "${workDir}/vm2" '[{"port":27017,"label":"27017","allow":true},{"port":8080,"label":"8080","allow":true}]' vm2 </dev/null >"${workDir}/vm2.log" 2>&1 &
  local p_c1=$!
  nsenter -n -t "$P_UNAUTH" "${process.execPath}" "${workDir}/harness.cjs" hold-clients "${workDir}/unauth" '[{"port":27017,"label":"27017"},{"port":6379,"label":"6379"},{"port":4001,"label":"4001"},{"port":8080,"label":"8080","allow":true}]' unauth </dev/null >"${workDir}/unauth.log" 2>&1 &
  local p_c2=$!

  for _ in $(seq 1 200); do
    [[ -f "${workDir}/vm2.ready" && -f "${workDir}/unauth.ready" ]] && break
    sleep 0.05
  done
  test -f "${workDir}/vm2.ready" || { echo "vm2.ready missing ($backend):" >&2; cat "${workDir}/vm2.err" "${workDir}/vm2.log" >&2 || true; exit 1; }
  test -f "${workDir}/unauth.ready" || { echo "unauth.ready missing ($backend):" >&2; cat "${workDir}/unauth.err" "${workDir}/unauth.log" >&2 || true; exit 1; }

  # Apply firewall MID-STREAM while unauthorized 27017/6379/4001 sockets are already ESTABLISHED!
  bash "$script" --iface ens3 --vm1-ip 10.0.1.10 --vm2-ip 10.0.1.11 --confirm-backend "$backend"
  # Re-apply to verify idempotency (zero duplicate rules)
  bash "$script" --iface ens3 --vm1-ip 10.0.1.10 --vm2-ip 10.0.1.11 --confirm-backend "$backend"

  touch "${workDir}/vm2.run" "${workDir}/unauth.run"
  for _ in $(seq 1 160); do
    [[ -f "${workDir}/vm2.result" && -f "${workDir}/unauth.result" ]] && break
    sleep 0.05
  done
  kill "$p_c1" "$p_c2" 2>/dev/null || true
  wait "$p_c1" "$p_c2" 2>/dev/null || true
  test -f "${workDir}/vm2.result" || { echo "vm2.result missing ($backend):" >&2; cat "${workDir}/vm2.log" >&2 || true; exit 1; }
  test -f "${workDir}/unauth.result" || { echo "unauth.result missing ($backend):" >&2; cat "${workDir}/unauth.log" >&2 || true; exit 1; }
  cp "${workDir}/vm2.result" "${workDir}/vm2.\${backend}.result"
  cp "${workDir}/unauth.result" "${workDir}/unauth.\${backend}.result"

  if [[ "$backend" == "iptables" ]]; then
    iptables -S DOCKER-USER > "${workDir}/rules.iptables"
    bash "$script" --remove
    iptables -S DOCKER-USER > "${workDir}/rules.iptables.after_remove"
  else
    nft list table inet vibeshield_vm1_filter > "${workDir}/rules.nftables"
    bash "$script" --remove
    nft list ruleset > "${workDir}/rules.nftables.after_remove"
  fi
}

# Add custom nftables table to confirm nftables rollback removes only vibeshield_vm1_filter
nft add table inet unrelated_user_table
run_round iptables "${IPTABLES_SCRIPT}" "${iptMockBin}"
run_round nftables "${NFTABLES_SCRIPT}" "${nftMockBin}"
`;

      const res = spawnSync('unshare', ['-Urn', 'bash', '-c', kernelScript], {
        encoding: 'utf8',
        timeout: 35000,
      });
      if (res.status !== 0) {
        throw new Error(
          `Isolated kernel netns test failed:\nSTDOUT:\n${res.stdout}\nSTDERR:\n${res.stderr}`
        );
      }

      for (const backend of ['iptables', 'nftables'] as const) {
        const unauth = JSON.parse(
          readFileSync(path.join(workDir, `unauth.${backend}.result`), 'utf8')
        );
        const vm2 = JSON.parse(readFileSync(path.join(workDir, `vm2.${backend}.result`), 'utf8'));

        // Unauthorized NEW + pre-existing ESTABLISHED on 27017, 6379, 4001 MUST ALL DROP
        expect(unauth.new_27017.ok, `${backend} unauth NEW 27017`).toBe(false);
        expect(unauth.est_27017.ok, `${backend} unauth EST 27017`).toBe(false);
        expect(unauth.est_6379.ok, `${backend} unauth EST 6379`).toBe(false);
        expect(unauth.est_4001.ok, `${backend} unauth EST 4001`).toBe(false);

        // Unrelated port 8080 remains unaffected even for ESTABLISHED and NEW connections
        expect(unauth.est_8080.ok, `${backend} unrelated EST 8080`).toBe(true);
        expect(unauth.new_8080.ok, `${backend} unrelated NEW 8080`).toBe(true);

        // Authorized VM2 receives replies on pre-existing ESTABLISHED & NEW 27017, 6379, 4001, 8080
        expect(vm2.est_27017.ok, `${backend} vm2 EST 27017`).toBe(true);
        expect(vm2.new_27017.ok, `${backend} vm2 NEW 27017`).toBe(true);
        expect(vm2.new_6379.ok, `${backend} vm2 NEW 6379`).toBe(true);
        expect(vm2.new_4001.ok, `${backend} vm2 NEW 4001`).toBe(true);
        expect(vm2.est_8080.ok, `${backend} vm2 EST 8080`).toBe(true);
      }

      // Idempotency & rollback verification for iptables
      const iptRules = readFileSync(path.join(workDir, 'rules.iptables'), 'utf8')
        .trim()
        .split('\n')
        .filter((l) => l.includes('vibeshield-vm1-isolation'));
      // 3 protected ports * 2 rules (RETURN + DROP) + 1 trailing RELATED,ESTABLISHED = 7 lines (zero duplicates after re-apply)
      expect(iptRules).toHaveLength(7);

      const iptAfterRemove = readFileSync(
        path.join(workDir, 'rules.iptables.after_remove'),
        'utf8'
      );
      expect(iptAfterRemove).not.toContain('vibeshield-vm1-isolation');
      expect(iptAfterRemove).toContain('custom-user-keep');
      expect(iptAfterRemove).toContain('-A DOCKER-USER -j RETURN');

      // Rollback verification for nftables preserves unrelated tables
      const nftAfterRemove = readFileSync(
        path.join(workDir, 'rules.nftables.after_remove'),
        'utf8'
      );
      expect(nftAfterRemove).not.toContain('vibeshield_vm1_filter');
      expect(nftAfterRemove).toContain('unrelated_user_table');
    },
    45000
  );
});
