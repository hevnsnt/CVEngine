import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {serviceCount, unprovenLine} from '../static/cve/ports-logic.js';

const app = readFileSync(new URL('../static/cve/app.js', import.meta.url), 'utf8');

test('the count is the services, and an address that accepts everything has one line', () => {
  const flooded = {ports: [{number: 80}, {number: 443}], open_ports_total: 1564, unproven_ports: 1562, ports_note: 'This address accepts connections on every port, 2 real services found.'};
  assert.equal(serviceCount({ips: [flooded, {ports: [{number: 22}]}]}), 3);
  assert.equal(unprovenLine(flooded), 'This address accepts connections on every port, 2 real services found. 1,564 ports accept a connection in all.');
});

test('an ordinary address, and a server that sends no such field, have no line', () => {
  assert.equal(unprovenLine({ports: [{number: 9999}], open_ports_total: 1, unproven_ports: 0, ports_note: ''}), '');
  assert.equal(unprovenLine({ports: []}), '');
  assert.equal(serviceCount({}), 0);
});

test('the host page shows the line in the exposed surface and in Services', () => {
  assert.equal(app.split('unprovenLine(ip)').length - 1, 2);
});
