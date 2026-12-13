// Exercise InvenTree's actual stock dialogs in an isolated browser profile.
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('../../tmp/external/inventree/src/frontend/node_modules/@playwright/test');

async function main() {
  const config = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
  const credentials = JSON.parse(fs.readFileSync(config.credentials, 'utf8'));
  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const page = await browser.newPage({ viewport: { width: 1440, height: 1100 } });
  page.setDefaultTimeout(45000);
  const records = [];
  const network = [];
  page.on('response', response => {
    const url = new URL(response.url());
    if (url.pathname.startsWith('/api/')) network.push({ path: url.pathname, method: response.request().method(), status: response.status(),
      authorization_present: Boolean(response.request().headers()['authorization']),
      set_cookie_attributes: (response.headers()['set-cookie'] || '').split('\n').filter(Boolean).map(h => h.split(';').slice(1)) });
  });
  page.on('requestfailed', request => network.push({ path: new URL(request.url()).pathname, failure: request.failure()?.errorText }));
  const api = async (url, options = {}) => {
    const response = await fetch('http://127.0.0.1:18080/api/' + url, {
      ...options, headers: { Authorization: 'Token ' + credentials.token, 'Content-Type': 'application/json' }
    });
    if (!response.ok) throw new Error(`readback/setup ${response.status}`);
    return response.json();
  };
  try {
    const user = await api('user/me/');
    for (const tip of user.tips || []) {
      if (tip.tip_id === 'org.inventree.i.tip.ftug' && !tip.finished) {
        await api(`user/me/tips/${tip.pk}/`, { method: 'PATCH', body: JSON.stringify({ finished: true }) });
      }
    }
    // Use the real login endpoint to create the browser fixture. Stock changes
    // below still use the unmodified application's rendered dialogs.
    const session = page.context().request;
    await session.get(config.web_url + '/api/auth/v1/auth/session');
    const csrf = (await page.context().cookies()).find(c => c.name === 'csrftoken')?.value || '';
    const login = await session.post(config.web_url + '/api/auth/v1/auth/login', {
      data: { username: credentials.username, password: credentials.password }, headers: { 'X-CSRFToken': csrf }
    });
    if (!login.ok() || !(await login.json()).meta?.is_authenticated) throw new Error('browser authentication fixture failed');
    await page.goto(config.web_url + `/web/stock/item/${config.items[0]}/details`, { waitUntil: 'networkidle' });
    for (const [operation, quantity, expected] of [['add', 7, 17], ['remove', 3, 14], ['count', 19, 19], ['transfer', 19, 19]]) {
      await page.getByLabel('action-menu-stock-operations', { exact: true }).click();
      const title = operation[0].toUpperCase() + operation.slice(1) + ' Stock';
      await page.getByRole('menuitem').filter({ hasText: new RegExp(`^${title}$`) }).click();
      await page.getByLabel('number-field-quantity', { exact: true }).fill(String(quantity));
      if (operation === 'transfer') {
        await page.getByLabel('tree-field-location', { exact: true }).fill('Research assembly');
        await page.getByRole('option', { name: /Research assembly/ }).click();
      }
      const responsePromise = page.waitForResponse(r => r.request().method() === 'POST' && new URL(r.url()).pathname === `/api/stock/${operation}/`);
      await page.getByRole('button', { name: 'Submit', exact: true }).click();
      const response = await responsePromise;
      const item = await api(`stock/${config.items[0]}/`);
      const row = { operation, http_status: response.status(),
        declared_intent: response.request().headers()['x-intent-declaration'] || null,
        state: { pk: item.pk, quantity: String(item.quantity), location: item.location } };
      records.push(row);
      fs.writeFileSync(config.web_output, JSON.stringify(records, null, 2));
      if (!response.ok() || Number(item.quantity) !== expected || (operation === 'transfer' && item.location !== config.location)) {
        throw new Error(`stock ${operation} acceptance failed: ${JSON.stringify(row)}`);
      }
      await page.getByRole('dialog').waitFor({ state: 'hidden' });
    }
    await page.screenshot({ path: config.web_screenshot, fullPage: true });
    console.log(JSON.stringify({ client: 'upstream-web-ui', operations: records.length, passed: true }));
  } catch (error) {
    await page.screenshot({ path: config.web_screenshot, fullPage: true });
    // Keep diagnostics local; never export cookies, credentials or auth storage.
    const cookies = (await page.context().cookies()).map(({value, ...attributes}) => attributes);
    fs.writeFileSync(config.web_output + '.diagnostic.txt', (await page.locator('body').innerText()) + '\n' + error.stack + '\n' + JSON.stringify({network,cookies}, null, 2));
    throw error;
  } finally {
    await browser.close();
  }
}
main().catch(error => { console.error(error.message); process.exitCode = 1; });
