const CLEAN_GIT_ENV_KEYS = [
  'PATH', 'Path', 'PATHEXT', 'SYSTEMROOT', 'SystemRoot', 'SYSTEMDRIVE', 'WINDIR', 'COMSPEC',
  'HOME', 'USERPROFILE', 'TMP', 'TEMP', 'TMPDIR', 'LANG', 'LC_ALL', 'TZ',
];

export function buildCleanGitEnv(baseEnv = process.env, { extraPath = [] } = {}) {
  const env = {};
  for (const key of CLEAN_GIT_ENV_KEYS) {
    if (typeof baseEnv[key] === 'string' && baseEnv[key].length > 0) env[key] = baseEnv[key];
  }
  const extras = extraPath.filter(Boolean);
  if (extras.length > 0) {
    const sep = process.platform === 'win32' ? ';' : ':';
    const existing = env.PATH || env.Path || '';
    env.PATH = [...extras, ...(existing ? [existing] : [])].join(sep);
    delete env.Path;
  }
  env.GIT_TERMINAL_PROMPT = '0';
  env.GIT_CONFIG_NOSYSTEM = '1';
  env.GIT_CONFIG_GLOBAL = process.platform === 'win32' ? 'NUL' : '/dev/null';
  return env;
}
