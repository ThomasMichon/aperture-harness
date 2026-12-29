import { createHash } from 'node:crypto';
import { assertContainerName } from '../containers/manager.mjs';

// Phase 6.2: Gantry Gateway Telemetry Pod Specification (`VictoriaMetrics` + `VictoriaLogs` + `Grafana`).
// - Single-node VictoriaMetrics (90-day retention, private internal network/pod only).
// - Single-node VictoriaLogs (30-day retention, 10 GiB fleet disk budget, OTLP ingest).
// - Authenticated Grafana (anonymous access disabled, password via secret file, loopback/proxy only,
//   pre-provisioned read-only VictoriaMetrics + VictoriaLogs datasources).

export const DEFAULT_VICTORIA_METRICS_IMAGE = 'docker.io/victoriametrics/victoria-metrics:v1.106.1';
export const DEFAULT_VICTORIA_LOGS_IMAGE = 'docker.io/victoriametrics/victoria-logs:v1.0.0-victorialogs';
export const DEFAULT_GRAFANA_IMAGE = 'docker.io/grafana/grafana-oss:11.4.0';

const SAFE_NETWORK_RE = /^[a-zA-Z0-9._:-]{1,64}$/u;
const SAFE_IMAGE_RE = /^[a-zA-Z0-9._:/@-]{1,256}$/u;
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
  network = 'aperture-telemetry-internal',
  dataRoot = '/var/lib/aperture-gateway/telemetry-pod',
  grafanaPasswordFile = '/run/aperture-telemetry/grafana-admin.password',
  metricsRetentionDays = 90,
  logsRetentionDays = 30,
  logsMaxDiskGiB = 10,
  grafanaBindHost = '127.0.0.1',
  grafanaPort = 3000,
  victoriaMetricsImage = DEFAULT_VICTORIA_METRICS_IMAGE,
  victoriaLogsImage = DEFAULT_VICTORIA_LOGS_IMAGE,
  grafanaImage = DEFAULT_GRAFANA_IMAGE,
  restart = 'unless-stopped',
} = {}) {
  if (!SAFE_NAMESPACE_RE.test(namespace)) throw new Error(`Invalid telemetry pod namespace: ${String(namespace)}`);
  if (!podName && (!network || !SAFE_NETWORK_RE.test(network))) {
    throw new Error(`Invalid private telemetry network: ${String(network)}`);
  }
  assertAbsPath(dataRoot, 'dataRoot');
  assertAbsPath(grafanaPasswordFile, 'grafanaPasswordFile');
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
  if (!Number.isInteger(logsMaxDiskGiB) || logsMaxDiskGiB < 1 || logsMaxDiskGiB > 1024) {
    throw new Error(`Invalid logsMaxDiskGiB: ${String(logsMaxDiskGiB)}`);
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
    network: podName ? null : network,
    restart,
    endpoints: Object.freeze({
      otlpMetrics: `http://${vmHost}:8428/opentelemetry/v1/metrics`,
      otlpLogs: `http://${vlHost}:9428/insert/opentelemetry/v1/logs`,
      grafanaUi: `http://${grafanaBindHost}:${grafanaPort}`,
    }),
    datasourcesYaml,
    containers: Object.freeze({
      victoriaMetrics: Object.freeze({
        name: vmName,
        role: 'telemetry-metrics',
        image: victoriaMetricsImage,
        publishPort: false,
        dataDir: `${dataRoot}/victoriametrics`,
        args: Object.freeze([
          '-storageDataPath=/victoria-metrics-data',
          `-retentionPeriod=${metricsRetentionDays}d`,
          '-httpListenAddr=:8428',
          '-opentelemetry.usePrometheusNaming=true',
        ]),
      }),
      victoriaLogs: Object.freeze({
        name: vlName,
        role: 'telemetry-logs',
        image: victoriaLogsImage,
        publishPort: false,
        dataDir: `${dataRoot}/victorialogs`,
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
        port: grafanaPort,
        dataDir: `${dataRoot}/grafana`,
        passwordFile: grafanaPasswordFile,
        env: Object.freeze({
          GF_AUTH_ANONYMOUS_ENABLED: 'false',
          GF_USERS_ALLOW_SIGN_UP: 'false',
          GF_SECURITY_ADMIN_USER: 'aperture-admin',
          GF_SECURITY_ADMIN_PASSWORD__FILE: '/run/secrets/grafana_admin_password',
          GF_ANALYTICS_REPORTING_ENABLED: 'false',
          GF_ANALYTICS_CHECK_FOR_UPDATES: 'false',
        }),
      }),
    }),
  });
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
export function buildTelemetryPodRunArgs(spec, { configHash = computeTelemetryPodConfigHash(spec) } = {}) {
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
      '-p', `${gf.bindHost}:${gf.port}:3000`,
      '-v', `${gf.dataDir}:/var/lib/grafana`,
      '-v', `${gf.passwordFile}:/run/secrets/grafana_admin_password:ro`,
      ...Object.entries(gf.env).flatMap(([k, v]) => ['-e', `${k}=${v}`]),
      gf.image,
    ],
  };
}
