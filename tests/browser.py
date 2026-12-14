from playwright.sync_api import sync_playwright
from pathlib import Path
import json
with sync_playwright() as pw:
    b = pw.chromium.launch()
    for w in [1440, 390, 320]:
        p = b.new_page(viewport={'width': w, 'height': 1020})
        errors = []
        p.on('pageerror', lambda e: errors.append(str(e)))
        p.on('console', lambda e: errors.append(e.text) if e.type == 'error' else None)
        p.set_default_timeout(3000)
        p.goto(Path('web/index.html').resolve().as_uri())
        print(w, errors, p.evaluate('document.documentElement.scrollWidth'), p.inner_text('#summary'))
        assert p.evaluate('document.documentElement.scrollWidth') == w
        assert p.inner_text('#monthly') == '$9,720'
        p.click('#watch')
        p.wait_for_function('document.querySelector("#film").readyState >= 2', timeout=15000)
        p.click('[data-start="40"]')
        p.wait_for_function('document.querySelector("#film").currentTime >= 40')
        p.keyboard.press('Escape')
        p.wait_for_function('document.querySelector("#film").paused')
        p.click('#samples button:nth-child(2)')
        assert 'Probe' in p.inner_text('#rows')
        p.click('#samples button:nth-child(3)')
        assert p.locator('#summary b').first.inner_text() == '0'
        p.click('#edit')
        p.fill('#next', '{bad')
        p.click('#apply')
        assert p.inner_text('#error')
        p.fill('#next', '{"dst_ip":"fd00:ec2::254","port":80}\n{"fqdn":"<img src=x>","port":443}')
        p.click('#apply')
        assert p.locator('#rows img').count() == 0 and 'Probe' in p.inner_text('#rows')
        with p.expect_download() as d:
            p.click('#download')
        assert len(json.loads(d.value.path().read_text())['rows']) == 3
        p.click('#openEditor')
        p.set_input_files('#nextFile', 'examples/candidate.json')
        p.wait_for_function('document.querySelector("#next").value.includes("s3.")')
        p.click('#apply')
        assert 'Check NAT' in p.inner_text('#rows')
        p.fill('#search', 's3')
        assert p.locator('#rows tr').count() == 1
        p.click('.views a[href="#cost"]')
        p.fill('#rate', '12.50')
        assert p.inner_text('#monthly') == '$2,700'
        p.click('.views a[href="#plans"]')
        p.select_option('#plan', '199')
        p.select_option('#cycle', '12')
        assert '$1,910.4' in p.inner_text('#total')
        p.click('#theme')
        p.click('.views a[href="#guide"]')
        p.click('#commands button:nth-child(2)')
        assert 'diff' in p.inner_text('#code')
        print(errors)
        assert not errors
        p.close()
