import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { assertContainerName } from '../containers/manager.mjs';

// Phase 6.2: Gantry Gateway Telemetry Pod Specification (`VictoriaMetrics` + `VictoriaLogs` + `Grafana`).
// - Single-node VictoriaMetrics (90-day retention, private internal network/pod only).
// - Single-node VictoriaLogs (30-day retention, 10 GiB fleet disk budget, native JSONL + OTLP protobuf).
// - Authenticated Grafana (anonymous access disabled, password via secret file, loopback/proxy only,
//   pre-provisioned read-only VictoriaMetrics + VictoriaLogs datasources with plugin 0.13.0).

export const DEFAULT_VICTORIA_METRICS_IMAGE = 'docker.io/victoriametrics/victoria-metrics:v1.106.1';
export const DEFAULT_VICTORIA_LOGS_IMAGE = 'docker.io/victoriametrics/victoria-logs:v1.0.0-victorialogs';
export const DEFAULT_GRAFANA_IMAGE = 'docker.io/grafana/grafana-oss:11.4.0';
export const DEFAULT_VICTORIA_LOGS_PLUGIN = 'victoriametrics-logs-datasource 0.13.0';

const SAFE_NETWORK_RE = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,63}$/u;
const FORBIDDEN_NETWORK_MODES = new Set(['host', 'none', 'slirp4netns', 'pasta', 'bridge', 'default']);
const SAFE_IMAGE_RE = /^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,255}$/u;
const SAFE_NAMESPACE_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/iu;

function assertAbsPath(val, label) {
  if (typeof val !== 'string' || !val.startsWith('/')) {
    throw new Error(`${label} must be an absolute container-host path: ${String(val)}`);
  }
  return val;
}

export function buildTelemetryPodSpec({
  namespace = 'default',
  podName = null,
  network = null,
  dataRoot = null,
  grafanaPasswordFile = null,
  grafanaDatasourcesFile = null,
  metricsRetentionDays = 90,
  logsRetentionDays = 30,
  fleetMaxDiskGiB = 10,
  metricsMaxDiskGiB = 3,
  logsMaxDiskGiB = 6,
  grafanaMaxDiskGiB = 1,
  grafanaBindHost = '127.0.0.1',
  grafanaPort = 3000,
  grafanaUsernsMode = 'keep-id:uid=472,gid=472',
  grafanaHostUser = null,
  victoriaMetricsImage = DEFAULT_VICTORIA_METRICS_IMAGE,
  victoriaLogsImage = DEFAULT_VICTORIA_LOGS_IMAGE,
  grafanaImage = DEFAULT_GRAFANA_IMAGE,
  restart = 'unless-stopped',
} = {}) {
  if (!SAFE_NAMESPACE_RE.test(namespace)) throw new Error(`Invalid telemetry pod namespace: ${String(namespace)}`);
  // Namespace default storage roots, secret files, and internal networks so multiple harness instances never collide.
  const effectiveNetwork = network ?? `aperture-telemetry-${namespace}`;
  const effectiveDataRoot = dataRoot ?? `/var/lib/aperture-gateway/telemetry-pod/${namespace}`;
  const effectivePasswordFile = grafanaPasswordFile ?? `/run/aperture-telemetry/${namespace}/grafana-admin.password`;
  const effectiveDatasourcesFile = grafanaDatasourcesFile ?? `${effectiveDataRoot}/grafana-provisioning/datasources/aperture.yaml`;

  if (!podName) {
    const netLower = String(effectiveNetwork || '').toLowerCase();
    if (
      !effectiveNetwork
      || !SAFE_NETWORK_RE.test(effectiveNetwork)
      || FORBIDDEN_NETWORK_MODES.has(netLower)
      || netLower.startsWith('container:')
      || netLower.startsWith('ns:')
    ) {
      throw new Error(`Invalid private telemetry network (host/shared network modes are forbidden): ${String(effectiveNetwork)}`);
    }
  }
  assertAbsPath(effectiveDataRoot, 'dataRoot');
  assertAbsPath(effectivePasswordFile, 'grafanaPasswordFile');
  assertAbsPath(effectiveDatasourcesFile, 'grafanaDatasourcesFile');
  for (const [img, label] of [
    [victoriaMetricsImage, 'victoriaMetricsImage'],
    [victoriaLogsImage, 'victoriaLogsImage'],
    [grafanaImage, 'grafanaImage'],
  ]) {
    if (!SAFE_IMAGE_RE.test(img)) throw new Error(`Invalid ${label}: ${String(img)}`);
  }
  if (!Number.isInteger(metricsRetentionDays) || metricsRetentionDays < 1 || metricsRetentionDays > 3650) {
    throw new Error(`Invalid metricsRetentionDays: ${String(metricsRetentionDays)}`);
  }
  if (!Number.isInteger(logsRetentionDays) || logsRetentionDays < 1 || logsRetentionDays > 365) {
    throw new Error(`Invalid logsRetentionDays: ${String(logsRetentionDays)}`);
  }
  if (!Number.isInteger(fleetMaxDiskGiB) || fleetMaxDiskGiB < 3 || fleetMaxDiskGiB > 1024) {
    throw new Error(`Invalid fleetMaxDiskGiB: ${String(fleetMaxDiskGiB)}`);
  }
  if (!Number.isInteger(metricsMaxDiskGiB) || metricsMaxDiskGiB < 1) {
    throw new Error(`Invalid metricsMaxDiskGiB: ${String(metricsMaxDiskGiB)}`);
  }
  if (!Number.isInteger(logsMaxDiskGiB) || logsMaxDiskGiB < 1 || logsMaxDiskGiB > 1024) {
    throw new Error(`Invalid logsMaxDiskGiB: ${String(logsMaxDiskGiB)}`);
  }
  if (!Number.isInteger(grafanaMaxDiskGiB) || grafanaMaxDiskGiB < 1) {
    throw new Error(`Invalid grafanaMaxDiskGiB: ${String(grafanaMaxDiskGiB)}`);
  }
  if (metricsMaxDiskGiB + logsMaxDiskGiB + grafanaMaxDiskGiB > fleetMaxDiskGiB) {
    throw new Error(
      `Combined telemetry store quotas (${metricsMaxDiskGiB} + ${logsMaxDiskGiB} + ${grafanaMaxDiskGiB} GiB) exceed fleetMaxDiskGiB (${fleetMaxDiskGiB} GiB)`,
    );
  }
  if (grafanaBindHost !== '127.0.0.1' && grafanaBindHost !== '::1') {
    throw new Error(`Grafana must bind strictly to loopback (127.0.0.1 or ::1) behind Gateway proxy; got ${grafanaBindHost}`);
  }
  if (!Number.isInteger(grafanaPort) || grafanaPort < 1024 || grafanaPort > 65535) {
    throw new Error(`Invalid grafanaPort: ${String(grafanaPort)}`);
  }

  const vmName = `aperture-vm-${namespace}`;
  const vlName = `aperture-vl-${namespace}`;
  const gfName = `aperture-grafana-${namespace}`;
  assertContainerName(vmName);
  assertContainerName(vlName);
  assertContainerName(gfName);

  const vmHost = podName ? '127.0.0.1' : vmName;
  const vlHost = podName ? '127.0.0.1' : vlName;
  const bindHostFormatted = grafanaBindHost.includes(':') ? `[${grafanaBindHost}]` : grafanaBindHost;

  const datasourcesYaml = [
    'apiVersion: 1',
    'datasources:',
    '  - name: Aperture VictoriaMetrics',
    '    type: prometheus',
    '    access: proxy',
    `    url: http://${vmHost}:8428`,
    '    isDefault: true',
    '    editable: false',
    '  - name: Aperture VictoriaLogs',
    '    type: victoriametrics-logs-datasource',
    '    access: proxy',
    `    url: http://${vlHost}:9428`,
    '    editable: false',
    '',
  ].join('\n');

  return Object.freeze({
    kind: 'gateway-telemetry-pod',
    namespace,
    podName: podName || null,
    // In pod mode, Podman requires loopback port publishing and userns on the pod creation call, not on sibling containers.
    podPublishPort: podName ? `${bindHostFormatted}:${grafanaPort}:3000` : null,
    podUsernsMode: podName ? (grafanaUsernsMode || null) : null,
    network: podName ? null : effectiveNetwork,
    restart,
    endpoints: Object.freeze({
      // Native JSONL ingestion endpoints for zero-protobuf VictoriaMetrics & VictoriaLogs ingest,
      // alongside OTLP protobuf endpoints for external OpenTelemetry collectors.
      metricsImport: `http://${vmHost}:8428/api/v1/import`,
      logsImport: `http://${vlHost}:9428/insert/jsonline`,
      otlpMetricsProtobuf: `http://${vmHost}:8428/opentelemetry/v1/metrics`,
      otlpLogsProtobuf: `http://${vlHost}:9428/insert/opentelemetry/v1/logs`,
      grafanaUi: `http://${bindHostFormatted}:${grafanaPort}`,
    }),
    datasourcesYaml,
    storageQuotas: Object.freeze({
      fleetMaxDiskGiB,
      metricsMaxDiskGiB,
      logsMaxDiskGiB,
      grafanaMaxDiskGiB,
    }),
    containers: Object.freeze({
      victoriaMetrics: Object.freeze({
        name: vmName,
        role: 'telemetry-metrics',
        image: victoriaMetricsImage,
        publishPort: false,
        dataDir: `${effectiveDataRoot}/victoriametrics`,
        maxDiskGiB: metricsMaxDiskGiB,
        args: Object.freeze([
          '-storageDataPath=/victoria-metrics-data',
          `-retentionPeriod=${metricsRetentionDays}d`,
          '-storage.minFreeDiskSpaceBytes=1GiB',
          '-httpListenAddr=:8428',
          '-dedup.minScrapeInterval=1ms',
          '-opentelemetry.usePrometheusNaming=true',
        ]),
      }),
      victoriaLogs: Object.freeze({
        name: vlName,
        role: 'telemetry-logs',
        image: victoriaLogsImage,
        publishPort: false,
        dataDir: `${effectiveDataRoot}/victorialogs`,
        maxDiskGiB: logsMaxDiskGiB,
        args: Object.freeze([
          '-storageDataPath=/victoria-logs-data',
          `-retentionPeriod=${logsRetentionDays}d`,
          `-retention.maxDiskSpaceUsageBytes=${logsMaxDiskGiB}GiB`,
          '-httpListenAddr=:9428',
        ]),
      }),
      grafana: Object.freeze({
        name: gfName,
        role: 'telemetry-grafana',
        image: grafanaImage,
        bindHost: grafanaBindHost,
        bindHostFormatted,
        port: grafanaPort,
        usernsMode: grafanaUsernsMode || null,
        hostUser: grafanaHostUser || (typeof process.getuid === 'function' && typeof process.getgid === 'function' ? `${process.getuid()}:${process.getgid()}` : '1000:1000'),
        maxDiskGiB: grafanaMaxDiskGiB,
        dataDir: `${effectiveDataRoot}/grafana`,
        passwordFile: effectivePasswordFile,
        datasourcesFile: effectiveDatasourcesFile,
        env: Object.freeze({
          GF_AUTH_ANONYMOUS_ENABLED: 'false',
          GF_USERS_ALLOW_SIGN_UP: 'false',
          GF_SECURITY_ADMIN_USER: 'aperture-admin',
          GF_SECURITY_ADMIN_PASSWORD__FILE: '/run/secrets/grafana_admin_password',
          GF_INSTALL_PLUGINS: DEFAULT_VICTORIA_LOGS_PLUGIN,
          GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS: 'victoriametrics-logs-datasource',
          GF_ANALYTICS_REPORTING_ENABLED: 'false',
          GF_ANALYTICS_CHECK_FOR_UPDATES: 'false',
        }),
      }),
    }),
  });
}

/**
 * Materializes Grafana's read-only datasource provisioning file on disk and verifies the
 * admin password secret file is owner-only before launching the Telemetry Pod containers.
 */
export function writeTelemetryPodProvisioningFiles(spec, { verifyPasswordFile = false } = {}) {
  const gf = spec?.containers?.grafana;
  if (!gf?.datasourcesFile || typeof spec?.datasourcesYaml !== 'string') {
    throw new Error('Invalid telemetry pod spec: missing grafana.datasourcesFile or datasourcesYaml');
  }
  if (verifyPasswordFile) {
    if (!existsSync(gf.passwordFile)) {
      throw new Error(`Grafana admin password file not found: ${gf.passwordFile}`);
    }
    const st = statSync(gf.passwordFile);
    if (!st.isFile()) {
      throw new Error(`Grafana admin password path must be a regular file: ${gf.passwordFile}`);
    }
    if (process.platform !== 'win32') {
      const mode = st.mode & 0o777;
      if ((mode & 0o077) !== 0) {
        throw new Error(`Refusing group/world-readable Grafana password file (${mode.toString(8)}): ${gf.passwordFile}`);
      }
    }
    // Grafana strips trailing newlines from __FILE and falls back to default `admin` if empty!
    const stripped = readFileSync(gf.passwordFile, 'utf8').replace(/[\r\n]+$/gu, '');
    if (!stripped.length) {
      throw new Error(`Grafana admin password file must not be empty or newline-only: ${gf.passwordFile}`);
    }
  }
  const dir = dirname(gf.datasourcesFile);
  mkdirSync(dir, { recursive: true, mode: 0o755 });
  const tmpFile = join(dir, `.aperture-ds-${process.pid}-${randomBytes(4).toString('hex')}.tmp`);
  writeFileSync(tmpFile, spec.datasourcesYaml, { encoding: 'utf8', mode: 0o644 });
  if (process.platform !== 'win32') {
    try { chmodSync(tmpFile, 0o644); } catch { /* Best-effort POSIX permissions. */ }
  }
  renameSync(tmpFile, gf.datasourcesFile);
  return { datasourcesFile: gf.datasourcesFile, bytes: Buffer.byteLength(spec.datasourcesYaml, 'utf8') };
}

export function computeTelemetryPodConfigHash(spec) {
  const h = createHash('sha256');
  h.update(JSON.stringify(spec));
  return h.digest('hex').slice(0, 16);
}

/**
 * Generates deterministic zero-secret OCI `run` argv arrays for VictoriaMetrics, VictoriaLogs,
 * and Grafana containers inside the Gateway Telemetry Pod.
 */
export function buildTelemetryPodRunArgs(spec, {
  configHash = computeTelemetryPodConfigHash(spec),
  engine = 'podman',
  rootless = true,
} = {}) {
  const isPodman = String(engine || 'podman').toLowerCase() === 'podman';
  const nonPodmanUser = rootless ? '0:0' : (spec?.containers?.grafana?.hostUser || '1000:1000');
  if (!isPodman && spec.podName) {
    throw new Error('Docker engine does not support Podman --pod mode; omit podName and configure a private bridge network for Docker');
  }
  const netArgs = spec.podName ? ['--pod', spec.podName] : ['--network', spec.network];
  const baseLabels = (role) => [
    '--label', 'aperture.managed=true',
    '--label', `aperture.role=${role}`,
    '--label', `aperture.namespace=${spec.namespace}`,
    '--label', `aperture.configHash=${configHash}`,
  ];

  const vm = spec.containers.victoriaMetrics;
  const vl = spec.containers.victoriaLogs;
  const gf = spec.containers.grafana;

  return {
    victoriaMetrics: [
      'run', '-d',
      '--name', vm.name,
      '--restart', spec.restart,
      ...baseLabels(vm.role),
      ...netArgs,
      '-v', `${vm.dataDir}:/victoria-metrics-data`,
      vm.image,
      ...vm.args,
    ],
    victoriaLogs: [
      'run', '-d',
      '--name', vl.name,
      '--restart', spec.restart,
      ...baseLabels(vl.role),
      ...netArgs,
      '-v', `${vl.dataDir}:/victoria-logs-data`,
      vl.image,
      ...vl.args,
    ],
    grafana: [
      'run', '-d',
      '--name', gf.name,
      '--restart', spec.restart,
      ...baseLabels(gf.role),
      ...netArgs,
      // On Podman, map UID 472 -> host operator via `--userns keep-id`; on rootless Docker/nerdctl
      // container UID 0 maps to the host operator, while rootful engines run directly as `hostUser` (`uid:gid`)!
      ...(!spec.podName && isPodman && gf.usernsMode ? ['--userns', gf.usernsMode] : []),
      ...(!isPodman ? ['--user', nonPodmanUser] : []),
      ...(spec.podName ? [] : ['-p', `${gf.bindHostFormatted || gf.bindHost}:${gf.port}:3000`]),
      '-v', `${gf.dataDir}:/var/lib/grafana`,
      '-v', `${gf.passwordFile}:/run/secrets/grafana_admin_password:ro`,
      '-v', `${gf.datasourcesFile}:/etc/grafana/provisioning/datasources/aperture.yaml:ro`,
      ...Object.entries(gf.env).flatMap(([k, v]) => ['-e', `${k}=${v}`]),
      gf.image,
    ],
  };
}
