// Run the SQL files in deployment order on a disposable in-memory database.
// Keep both passes on the same database to check repeat installation.
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { PGlite } from '@electric-sql/pglite'
import { pgcrypto } from '@electric-sql/pglite/contrib/pgcrypto'

const dir = process.argv[2]
if (!dir) throw new Error('Usage: node replay.mjs path/to/03_database_core')

const read = file => readFile(join(dir, file), 'utf8')
const driver = await read('00_deploy_all.sql')
const files = Array.from(driver.matchAll(/^\\ir[ \t]+([\w]+\.sql)\s*$/gm), m => m[1])
assert.equal(files.length, 8, 'Deployment order changed. Check the source revision.')

const setup = new PGlite()
await setup.exec('CREATE DATABASE securebank')
const loadDataDir = await setup.dumpDataDir('none')
await setup.close()

const db = new PGlite({ database: 'securebank', loadDataDir, extensions: { pgcrypto } })
const expected = Array.from({ length: 31 }, (_, i) => 'T' + String(i + 1).padStart(2, '0'))
const keepDetail = new Set(['T09', 'T19', 'T24', 'T26', 'T31'])
const passes = []

try {
  const { rows: [version] } = await db.query('SHOW server_version')
  for (let pass = 1; pass <= 2; pass++) {
    const results = []
    for (const file of files) {
      // The psql pager is a client setting and has no SQL equivalent.
      const sql = (await read(file)).replace(/^\\pset pager off\s*$/m, '')
      for (const { rows } of await db.exec(sql)) {
        if (rows[0]?.test_id) results.push(...rows)
      }
    }
    assert.deepEqual(results.map(row => row.test_id), expected)
    for (const row of results) assert.equal(row.status, 'PASS', row.test_id)

    passes.push({
      pass,
      passed: results.map(row => row.test_id),
      details: Object.fromEntries(results
        .filter(row => keepDetail.has(row.test_id))
        .map(row => [row.test_id, row.detail])),
    })
  }
  console.log(JSON.stringify({ ...version, passes }, null, 2))
} finally {
  await db.close()
}
