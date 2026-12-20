const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const Ajv = require('ajv')
process.chdir(path.join(__dirname, '..'))
const read = file => JSON.parse(fs.readFileSync(file, 'utf8'))
const manifest = read('uads.json')
const registry = read('config/uads-requirements.json')
const valid = new Ajv({ allErrors: true }).compile(read('config/uads-schema.json'))
assert(valid(manifest), JSON.stringify(valid.errors))
function index(rows) {
  const result = new Map(rows.map(row => [row.id, row]))
  assert.equal(result.size, rows.length, 'duplicate requirement')
  return result
}
const expected = index(registry)
const actual = index(manifest.requirements)
const exceptions = index(manifest.exceptions)
assert.deepEqual(new Set(actual.keys()), new Set(expected.keys()))
for (const item of exceptions.values()) {
  assert(actual.get(item.id)?.status === 'Waived')
  assert(Date.parse(item.approvedOn) <= Date.now() && Date.parse(item.reviewBy) > Date.now())
}
function check(file) {
  assert(fs.realpathSync(file).startsWith(process.cwd() + path.sep) && fs.statSync(file).size > 0, file)
}
for (const item of actual.values()) {
  const rule = expected.get(item.id)
  assert(rule.verification && rule.sections && rule.gate)
  assert.equal(item.status === 'Waived', exceptions.has(item.id))
  assert.equal(item.applicability, exceptions.has(item.id) ? 'Approved Exception' : rule.applicability)
  assert(item.status !== 'Not Applicable' || rule.applicability === item.status)
  check(rule.evidence)
  check(item.evidence)
}
manifest.quality.forEach(check)
const release = read('config/release-metadata.json')
check(release.workflow)
check(release.versionSource)
assert(Object.values(read('config/performance-budgets.json').targets).every(x => x > 0))
console.log('Manifest and source references valid. Functional verification is tracked separately.')
