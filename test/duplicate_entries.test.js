"use strict";

const { expect } = require("chai");
const fs = require("fs");
const os = require("os");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../adm-zip");

// Regression test for GHSA-p634-w6r4-rjp2:
// a ZIP archive can declare the same entry name twice. adm-zip kept every entry
// in its entry list but only the last one in its name lookup table, so
// getEntry(name) returned the last duplicate while extractAllTo() wrote the
// first one to disk. An application validating an entry via getEntry() before
// extracting could approve one file's bytes while different bytes were written
// under that name. Archives declaring duplicate entry names must be rejected.

const DUPLICATE = /ADM-ZIP: Duplicate entry name/;

// Advisory PoC: an archive holding "a.txt" ("FIRST") and "b.txt" ("SECOND"),
// with the raw "a.txt" name bytes rewritten to "b.txt" in both the local and the
// central directory header, so the archive declares "b.txt" twice.
function craftDuplicateArchive() {
    const zip = new Zip({ noSort: true });
    zip.addFile("a.txt", Buffer.from("FIRST"));
    zip.addFile("b.txt", Buffer.from("SECOND"));
    const buf = Buffer.from(zip.toBuffer());

    const from = Buffer.from("a.txt");
    const to = Buffer.from("b.txt");
    let replaced = 0;
    for (let i = buf.indexOf(from); i !== -1; i = buf.indexOf(from, i + from.length)) {
        to.copy(buf, i);
        replaced++;
    }
    // one local file header + one central directory header
    expect(replaced).to.equal(2);
    return buf;
}

describe("ADM-ZIP - duplicate entry names (GHSA-p634-w6r4-rjp2)", () => {
    let destination;

    beforeEach(() => {
        destination = fs.mkdtempSync(pth.join(os.tmpdir(), "adm-zip-dup-"));
    });

    afterEach((done) => rimraf(destination, done));

    it("getEntry() rejects an archive that declares the same name twice", () => {
        const zip = new Zip(craftDuplicateArchive());
        expect(() => zip.getEntry("b.txt")).to.throw(DUPLICATE);
    });

    it("extractAllTo() rejects the archive without writing the duplicated file", () => {
        const zip = new Zip(craftDuplicateArchive());
        expect(() => zip.extractAllTo(destination, true)).to.throw(DUPLICATE);
        expect(fs.existsSync(pth.join(destination, "b.txt"))).to.equal(false);
    });

    it("validate-then-extract cannot approve one entry and extract another", () => {
        const zip = new Zip(craftDuplicateArchive());
        // validation step: an application inspects the named entry first
        expect(() => zip.getEntry("b.txt").getData()).to.throw(DUPLICATE);
        // even if that error is swallowed, the archive stays rejected
        expect(() => zip.getEntry("b.txt")).to.throw(DUPLICATE);
        expect(() => zip.readFile("b.txt")).to.throw(DUPLICATE);
        expect(() => zip.getEntries()).to.throw(DUPLICATE);
        expect(() => zip.extractAllTo(destination, true)).to.throw(DUPLICATE);
        expect(fs.existsSync(pth.join(destination, "b.txt"))).to.equal(false);
    });

    it("extractAllToAsync() rejects the archive", () => {
        const zip = new Zip(craftDuplicateArchive());
        return zip.extractAllToAsync(destination, true).then(
            () => {
                throw new Error("extractAllToAsync() extracted an archive with duplicate entry names");
            },
            (err) => {
                expect(err.message).to.match(DUPLICATE);
                expect(fs.existsSync(pth.join(destination, "b.txt"))).to.equal(false);
            }
        );
    });

    it("rejects the archive at load time when entries are read eagerly", () => {
        const buf = craftDuplicateArchive();
        expect(() => new Zip(buf, { readEntries: true })).to.throw(DUPLICATE);
    });

    it("still loads archives whose names only look like Object.prototype members", () => {
        const names = ["__proto__", "constructor", "hasOwnProperty", "toString", "valueOf", "a.txt"];
        const zip = new Zip();
        names.forEach((name) => zip.addFile(name, Buffer.from("content of " + name)));

        const reopened = new Zip(zip.toBuffer());
        expect(reopened.getEntries().map((e) => e.entryName).sort()).to.deep.equal(names.slice().sort());
        names.forEach((name) => {
            expect(reopened.readFile(name).toString()).to.equal("content of " + name);
        });
    });
});
