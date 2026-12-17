// Optional integration test. Uses a temporary, isolated profile and loopback data.
const { chromium } = require(process.env.PLAYWRIGHT_PATH || 'playwright');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'clip-test-'));
const base = 'http://127.0.0.1:8787';
let proc, browser;
async function start() {
  proc = spawn('./clipboard', ['--desktop-only'], {env:{...process.env, XDG_CONFIG_HOME:tmp}});
  proc.stderr.pipe(process.stderr);
  await new Promise((resolve,reject)=>{
    proc.stdout.on('data',d=>{ if (String(d).includes(base)) resolve(); });
    proc.once('exit',()=>reject(Error('Server stopped early')));
    proc.once('error',reject);
  });
}
async function stop() {
  if (proc && proc.exitCode === null) { const done=once(proc,'exit'); proc.kill(); await done; }
}
async function run() {
  await start();
  browser=await chromium.launch({executablePath: process.env.CHROMIUM_PATH, headless:true});
  const a=await browser.newPage({viewport:{width:1440,height:900}});
  const b=await browser.newPage({viewport:{width:390,height:844}});
  const faults=[];
  for(const page of [a,b]) {
    page.setDefaultTimeout(5000);
    page.on('pageerror',err=>faults.push(err.message));
    page.on('request',req=>{if (!req.url().startsWith(base+'/'))faults.push(req.url());});
  }
  const shot=async (page,name)=>{
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
    if(process.env.SHOTS) await page.screenshot({path:path.join(process.env.SHOTS,name+'.png'),fullPage:true});
  };
  const signIn=async(page,pw)=>{
    await page.goto(base);
    await page.fill('#password',pw);
    await page.click('#enter');
    await page.waitForSelector('#draft');
  };
  const initial='pencil river cloud 07', changed='hatchet pebble lemons';
  await a.goto(base);
  await a.waitForSelector('#confirm');
  await shot(a,'setup');
  await a.fill('#password',initial);
  await a.fill('#confirm',initial);
  await a.click('#enter');
  await a.waitForSelector('#draft');
  await shot(a,'empty');
  await signIn(b,initial);
  const text='https://example.org/article?name=a&ref=b';
  await b.fill('#draft',text);
  await b.click('#share');
  await a.getByText(text,{exact:true}).waitFor();
  const html='<img src=x onerror=alert(1)>\nStudy notes 🌐';
  await a.fill('#draft',html);
  await a.press('#draft','Control+Enter');
  await b.getByText(html,{exact:true}).waitFor();
  assert.equal(await b.locator('#clips img').count(),0);
  await shot(a,'desktop');
  await shot(b,'phone');
  await a.setViewportSize({width:768,height:960});
  await shot(a,'tablet');
  await a.context().grantPermissions(['clipboard-read','clipboard-write']);
  await a.bringToFront();
  await a.locator('.copy').first().click();
  await a.getByText('Copied',{exact:true}).first().waitFor();
  await a.locator('.remove').first().click();
  await b.getByText(html,{exact:true}).waitFor({state:'detached'});
  await a.click('#clear');
  await a.click('#erase');
  await b.waitForSelector('#empty');
  await a.click('#change');
  await a.fill('#old',initial);
  await a.fill('#newPassword',changed);
  await a.fill('#repeat',changed);
  await a.click('#save');
  await b.waitForSelector('#password');
  await stop();
  await start();
  await signIn(b,changed);
  await b.click('#lock');
  await b.waitForSelector('#password');
  await shot(b,'locked');
  await signIn(a,changed);
  await a.click('#shutdown');
  await a.click('#stop');
  await a.getByText('Server stopped', {exact:true}).waitFor();
  assert.deepEqual(faults,[]);
  console.log('Passed setup, two sessions, sync, literal text, copy, delete, clear, change, restart, lock, layout and local-only requests.');
}
run().catch(err=>{console.error(err);process.exitCode=1}).finally(async()=>{
  if(browser)await browser.close();
  await stop();
  fs.rmSync(tmp,{recursive:true,force:true});
});
