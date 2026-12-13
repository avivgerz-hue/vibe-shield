// Standalone, project-local installer. Run with Node 20+ from a source checkout.
import { lstatSync, mkdirSync, readFileSync, readdirSync, realpathSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { fileURLToPath } from 'node:url';

const name = 'vibe-shield';
const source = fileURLToPath(new URL('../SKILL.md', import.meta.url));

function directory(path, create) {
  if (create) {
    try { mkdirSync(path); } catch (error) {
      if (error.code !== 'EEXIST') throw error;
    }
  }
  if (!lstatSync(path).isDirectory()) throw new Error('Expected a real directory: ' + path);
  return path;
}

function main() {
  const { values, positionals } = parseArgs({
    options: { window: { type: 'boolean' }, check: { type: 'boolean' } },
    allowPositionals: true
  });
  if (positionals.length !== 1 || !positionals[0]) {
    throw new Error('Usage: node scripts/install-grok.mjs [--window] [--check] <existing-project>');
  }
  const bytes = readFileSync(source);
  const text = bytes.toString('utf8').replaceAll('\r\n', '\n');
  const header = text?.match(/^---\n[\s\S]*?\n(?=---\n)/)?.[0];
  if (!header || !header.includes('\nname: ' + name + '\n') ||
      !/^description: \S/m.test(header) || /^user-invocable: (?!true$)/m.test(header)) {
    throw new Error('Invalid or hidden skill: ' + name);
  }
  const root = realpathSync(positionals[0]);
  const host = directory(join(root, values.window ? '.agents' : '.grok'), !values.check);
  const skills = directory(join(host, 'skills'), !values.check);
  const target = join(skills, name);
  const file = join(target, 'SKILL.md');
  if (!values.check) {
    try {
      mkdirSync(target);
      writeFileSync(file, bytes, { flag: 'wx' });
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
    }
  }
  directory(target, false);
  if (!lstatSync(file).isFile() || !readFileSync(file).equals(bytes) || readdirSync(target).length !== 1) {
    throw new Error('Skill differs from source. Review existing files in ' + target);
  }
  console.log('Verified ' + file);
}

try { main(); } catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
