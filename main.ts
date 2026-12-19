// Fast log redactor for make.fun's "Fastest Log Secret Redactor" bounty.
//
// The brief runs three passes over the log, in order: API keys, then e-mail
// addresses, then card numbers. Every character the three patterns name is
// ASCII, so working on the raw UTF-8 bytes gives exactly the result the
// patterns give on the decoded text, and a multi-byte character is never cut:
// slices only ever split at ASCII match boundaries.
//
// Each pass scans for cheap candidates ('_', '@', a digit after a word
// boundary) with native searches where it can, and copies the untouched spans
// between matches with subarray + one Buffer.concat.
import fs from 'node:fs';
import path from 'node:path';

const KEY_TOKEN = Buffer.from('[KEY]');
const EMAIL_TOKEN = Buffer.from('[EMAIL]');
const CARD_TOKEN = Buffer.from('[CARD]');

const UNDERSCORE = 95;
const AT = 64;
const DOT = 46;
const DASH = 45;
const SPACE = 32;

const isDigit = (b) => b >= 48 && b <= 57;
const isUpper = (b) => b >= 65 && b <= 90;
const isLower = (b) => b >= 97 && b <= 122;
const isLetter = (b) => isUpper(b) || isLower(b);
const isWord = (b) => isLetter(b) || isDigit(b) || b === UNDERSCORE;
// [A-Za-z0-9_-]: what may follow sk_/pk_/mfk_, 12 or more of them.
const isKeyChar = (b) => isWord(b) || b === DASH;
// [A-Za-z0-9._%+-]: an e-mail's local part.
const isLocalChar = (b) => isWord(b) || b === DOT || b === 37 || b === 43 || b === DASH;
// [A-Za-z0-9.-]: an e-mail's domain (no underscore).
const isDomainChar = (b) => isLetter(b) || isDigit(b) || b === DOT || b === DASH;

// Pass 1: /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g -> [KEY]
function redactKeys(buf) {
  const n = buf.length;
  let i = buf.indexOf(UNDERSCORE);
  if (i < 0) return buf;
  const parts = [];
  let last = 0;
  while (i >= 0 && i < n) {
    let start = -1;
    if (i >= 2) {
      const a = buf[i - 2];
      const b = buf[i - 1];
      if ((a === 115 && b === 107) || (a === 112 && b === 107)) start = i - 2;
    }
    if (start < 0 && i >= 3 && buf[i - 3] === 109 && buf[i - 2] === 102 && buf[i - 1] === 107) start = i - 3;
    if (start >= 0) {
      let e = i + 1;
      while (e < n && isKeyChar(buf[e])) e++;
      if (e - (i + 1) >= 12) {
        parts.push(buf.subarray(last, start), KEY_TOKEN);
        last = e;
        i = buf.indexOf(UNDERSCORE, e);
        continue;
      }
    }
    i = buf.indexOf(UNDERSCORE, i + 1);
  }
  if (parts.length === 0) return buf;
  parts.push(buf.subarray(last));
  return Buffer.concat(parts);
}

// Pass 2: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
function redactEmails(buf) {
  const n = buf.length;
  let i = buf.indexOf(AT);
  if (i < 0) return buf;
  const parts = [];
  let last = 0;
  let floor = 0;
  while (i >= 0 && i < n) {
    let s = i;
    while (s > floor && isLocalChar(buf[s - 1])) s--;
    let end = -1;
    if (s < i) {
      let e = i + 1;
      while (e < n && isDomainChar(buf[e])) e++;
      // The domain is greedy and gives characters back until a dot and two
      // letters can end it: the rightmost dot with two letters after it wins.
      for (let d = e - 1; d >= i + 2; d--) {
        if (buf[d] === DOT) {
          let t = d + 1;
          while (t < n && isLetter(buf[t])) t++;
          if (t - (d + 1) >= 2) {
            end = t;
            break;
          }
        }
      }
    }
    if (end >= 0) {
      parts.push(buf.subarray(last, s), EMAIL_TOKEN);
      last = end;
      floor = end;
      i = buf.indexOf(AT, end);
    } else {
      i = buf.indexOf(AT, i + 1);
    }
  }
  if (parts.length === 0) return buf;
  parts.push(buf.subarray(last));
  return Buffer.concat(parts);
}

// The last three groups of /\b(?:\d{4}[- ]?){3}\d{4}\b/, with the regex's own
// backtracking order: each group takes its separator when there is one, and
// gives it back only when the rest cannot match.
function matchCard(buf, n, p, group) {
  if (p + 4 > n) return -1;
  for (let k = 0; k < 4; k++) {
    if (!isDigit(buf[p + k])) return -1;
  }
  if (group === 3) {
    const e = p + 4;
    if (e < n && isWord(buf[e])) return -1;
    return e;
  }
  const q = p + 4;
  if (q < n && (buf[q] === DASH || buf[q] === SPACE)) {
    const r = matchCard(buf, n, q + 1, group + 1);
    if (r >= 0) return r;
  }
  return matchCard(buf, n, q, group + 1);
}

// Pass 3: /\b(?:\d{4}[- ]?){3}\d{4}\b/g -> [CARD]
function redactCards(buf) {
  const n = buf.length;
  const parts = [];
  let last = 0;
  let i = 0;
  while (i < n) {
    if (isDigit(buf[i]) && (i === 0 || !isWord(buf[i - 1]))) {
      const end = matchCard(buf, n, i, 0);
      if (end >= 0) {
        parts.push(buf.subarray(last, i), CARD_TOKEN);
        last = end;
        i = end;
        continue;
      }
    }
    i++;
  }
  if (parts.length === 0) return buf;
  parts.push(buf.subarray(last));
  return Buffer.concat(parts);
}

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';

const names = fs.readdirSync(inDir);
const name = names.find((f) => f.endsWith('.in')) || names[0];
const data = fs.readFileSync(path.join(inDir, name));
const out = redactCards(redactEmails(redactKeys(data)));
fs.writeFileSync(path.join(outDir, name.replace(/\.in$/, '.out')), out);
