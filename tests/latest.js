// Описание выпуска для автообновления (его читает программа).
const fs = require('fs');
const v = process.env.V;
const repo = process.env.GITHUB_REPOSITORY;
process.stdout.write(JSON.stringify({
  version: v,
  notes: fs.readFileSync('CHANGES.md', 'utf8'),
  pub_date: new Date().toISOString(),
  platforms: {
    'windows-x86_64': {
      signature: fs.readFileSync('dist/Lueckenfuchs-setup.exe.sig', 'utf8').trim(),
      url: `https://github.com/${repo}/releases/download/v${v}/Lueckenfuchs-setup.exe`,
    },
  },
}, null, 2));
