var fs = require('fs');
var path = require('path');

var DEFAULT_LIST = path.join(__dirname, '../../data/compromised-npm-packages.txt');

function addVersion(into, name, version) {
    if (!name || !version) return;
    if (!into.has(name)) into.set(name, new Set());
    into.get(name).add(String(version));
}

function walkLockDependencies(deps, into) {
    if (!deps) return;
    Object.keys(deps).forEach(function(name) {
        var meta = deps[name] || {};
        addVersion(into, name, meta.version);
        walkLockDependencies(meta.dependencies, into);
    });
}

function readLockfile(lockPath) {
    var data = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    var installed = new Map();

    if (data.packages) {
        Object.keys(data.packages).forEach(function(pkgPath) {
            if (!pkgPath) return;
            var meta = data.packages[pkgPath] || {};
            var name = pkgPath.split('node_modules/').pop();
            addVersion(installed, name, meta.version);
        });
    }

    walkLockDependencies(data.dependencies, installed);
    return installed;
}

function readIndicatorList(listPath) {
    var indicators = new Map();
    fs.readFileSync(listPath, 'utf8').split(/\r?\n/).forEach(function(line) {
        line = line.trim();
        if (!line || line.charAt(0) === '#') return;
        if (line.indexOf('npm:') === 0) line = line.slice(4);
        var at = line.lastIndexOf('@');
        if (at <= 0) return;
        addVersion(indicators, line.slice(0, at), line.slice(at + 1));
    });
    return indicators;
}

function compare(installed, indicators) {
    var matches = [];
    var sameName = [];
    var checked = 0;

    installed.forEach(function(versions, name) {
        checked += versions.size;
        if (!indicators.has(name)) return;
        var bad = indicators.get(name);
        var hit = [];
        versions.forEach(function(version) {
            if (bad.has('*') || bad.has(version)) hit.push(version);
        });
        if (hit.length) {
            matches.push({ name: name, versions: hit.sort() });
        } else {
            sameName.push({
                name: name,
                locked: Array.from(versions).sort()
            });
        }
    });

    matches.sort(function(a, b) { return a.name < b.name ? -1 : 1; });
    sameName.sort(function(a, b) { return a.name < b.name ? -1 : 1; });
    return { checked: checked, matches: matches, sameName: sameName };
}

function formatReport(result) {
    var lines = [];
    lines.push('Checked ' + result.checked + ' installed package versions.');

    if (!result.matches.length) {
        lines.push('No installed package matches a known compromised version.');
    } else {
        lines.push('Compromised package versions found:');
        result.matches.forEach(function(match) {
            match.versions.forEach(function(version) {
                lines.push('  ' + match.name + '@' + version);
            });
        });
    }

    if (result.sameName.length) {
        lines.push('Installed under a name that has a compromised release, but not at that version:');
        result.sameName.forEach(function(item) {
            lines.push('  ' + item.name + '@' + item.locked.join(', '));
        });
    }

    return lines.join('\n');
}

function checkCompromisedPackages(options) {
    options = options || {};
    var rootDir = options.rootDir || path.join(__dirname, '../..');
    var lockPath = options.lockfile
        ? path.resolve(options.lockfile)
        : path.join(rootDir, 'package-lock.json');
    var listPath = options.listPath
        ? path.resolve(options.listPath)
        : DEFAULT_LIST;

    if (!fs.existsSync(lockPath)) {
        console.error('ERROR: Lockfile not found: ' + lockPath);
        return 2;
    }
    if (!fs.existsSync(listPath)) {
        console.error('ERROR: Compromised package list not found: ' + listPath);
        return 2;
    }

    var result = compare(readLockfile(lockPath), readIndicatorList(listPath));
    console.log(formatReport(result));
    return result.matches.length ? 1 : 0;
}

module.exports = {
    readLockfile: readLockfile,
    readIndicatorList: readIndicatorList,
    compare: compare,
    formatReport: formatReport,
    checkCompromisedPackages: checkCompromisedPackages
};
