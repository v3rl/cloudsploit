var expect = require('chai').expect;
var fs = require('fs');
var os = require('os');
var path = require('path');
var compromised = require('./compromisedPackages');

describe('compromisedPackages', function() {
    it('matches a known compromised version and ignores a later clean version', function() {
        var installed = new Map();
        installed.set('debug', new Set(['4.4.2', '4.4.3']));
        installed.set('axios', new Set(['1.22.0']));
        installed.set('left-pad', new Set(['1.3.0']));

        var indicators = new Map();
        indicators.set('debug', new Set(['4.4.2']));
        indicators.set('axios', new Set(['1.14.1', '0.30.4']));

        var result = compromised.compare(installed, indicators);

        expect(result.matches).to.deep.equal([
            { name: 'debug', versions: ['4.4.2'] }
        ]);
        expect(result.sameName.map(function(item) { return item.name; })).to.deep.equal(['axios']);
    });

    it('treats a version of * as every version of that package', function() {
        var installed = new Map();
        installed.set('peacenotwar', new Set(['9.1.7']));
        var indicators = new Map();
        indicators.set('peacenotwar', new Set(['*']));

        var result = compromised.compare(installed, indicators);

        expect(result.matches[0].versions).to.deep.equal(['9.1.7']);
    });

    it('reads name@version lines, including scoped names', function() {
        var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cs-ioc-'));
        var listPath = path.join(dir, 'list.txt');
        fs.writeFileSync(listPath, [
            '# comment',
            'debug@4.4.2',
            '@ctrl/tinycolor@4.1.1',
            'npm:axios@1.14.1'
        ].join('\n'));

        var indicators = compromised.readIndicatorList(listPath);

        expect(Array.from(indicators.get('debug'))).to.deep.equal(['4.4.2']);
        expect(Array.from(indicators.get('@ctrl/tinycolor'))).to.deep.equal(['4.1.1']);
        expect(Array.from(indicators.get('axios'))).to.deep.equal(['1.14.1']);
    });

    it('returns exit code 1 when the lockfile contains a compromised version', function() {
        var dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cs-lock-'));
        var lockPath = path.join(dir, 'package-lock.json');
        var listPath = path.join(dir, 'list.txt');
        fs.writeFileSync(lockPath, JSON.stringify({
            packages: {
                '': { name: 'example', version: '1.0.0' },
                'node_modules/debug': { version: '4.4.2' }
            }
        }));
        fs.writeFileSync(listPath, 'debug@4.4.2\n');

        var logs = [];
        var original = console.log;
        console.log = function(line) { logs.push(line); };
        var code;
        try {
            code = compromised.checkCompromisedPackages({
                lockfile: lockPath,
                listPath: listPath
            });
        } finally {
            console.log = original;
        }

        expect(code).to.equal(1);
        expect(logs.join('\n')).to.contain('debug@4.4.2');
    });
});
