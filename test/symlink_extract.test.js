"use strict";

const { expect } = require("chai");
const fs = require("fs");
const os = require("os");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../adm-zip");
const Utils = require("../util/utils");

// Regression tests for CVE-2026-76845 (GHSA-vwc7-r8mq-g2x9):
// sanitize() only proves that the textual entry path stays below the extraction
// root. When a symlink already exists inside that root (shared/predictable temp
// or CI workspace), extractAllTo(), extractAllToAsync() and extractEntryTo()
// followed it and wrote (and chmod-ed) files outside the root, without any
// traversal sequence in the archive. Extraction must refuse to write through a
// symlink found below the root, whether it is the entry itself or one of its
// parent directories.

const IN_THE_WAY = /ADM-ZIP: There is a file in the way/;

// Create a symlink; skip the test where the platform does not allow it
// (e.g. Windows without the symlink privilege). Directory links use a junction
// on Windows, which needs no privilege; the type is ignored elsewhere.
function link(ctx, target, path, isDir) {
    try {
        fs.symlinkSync(target, path, isDir ? "junction" : "file");
    } catch (e) {
        if (e.code === "EPERM" || e.code === "EACCES" || e.code === "ENOSYS") ctx.skip();
        throw e;
    }
}

function archive(entries) {
    const zip = new Zip();
    entries.forEach((e) => zip.addFile(e.name, e.content === undefined ? undefined : Buffer.from(e.content)));
    return new Zip(zip.toBuffer());
}

describe("ADM-ZIP - symlink in extraction target (CVE-2026-76845)", () => {
    let root;
    let destination;
    let outside;

    beforeEach(() => {
        root = fs.mkdtempSync(pth.join(os.tmpdir(), "adm-zip-symlink-"));
        destination = pth.join(root, "dest");
        outside = pth.join(root, "outside");
        fs.mkdirSync(destination);
        fs.mkdirSync(outside);
    });

    afterEach((done) => rimraf(root, done));

    describe("extractAllTo()", () => {
        it("does not overwrite a file outside the target through a symlinked entry (overwrite=true)", function () {
            const victim = pth.join(outside, "victim.txt");
            fs.writeFileSync(victim, "ORIGINAL");
            link(this, victim, pth.join(destination, "victim.txt"), false);

            const zip = archive([{ name: "victim.txt", content: "PWNED" }]);
            expect(() => zip.extractAllTo(destination, true)).to.throw(IN_THE_WAY);
            expect(fs.readFileSync(victim, "utf8")).to.equal("ORIGINAL");
        });

        it("does not create a file outside the target through a dangling symlink (overwrite=false)", function () {
            const victim = pth.join(outside, "new.txt");
            link(this, victim, pth.join(destination, "new.txt"), false);

            const zip = archive([{ name: "new.txt", content: "PWNED" }]);
            expect(() => zip.extractAllTo(destination, false)).to.throw(IN_THE_WAY);
            expect(fs.existsSync(victim)).to.equal(false);
        });

        it("does not write a file outside the target through a symlinked parent directory", function () {
            link(this, outside, pth.join(destination, "link"), true);

            const zip = archive([{ name: "link/planted.txt", content: "PWNED" }]);
            expect(() => zip.extractAllTo(destination)).to.throw(IN_THE_WAY);
            expect(fs.existsSync(pth.join(outside, "planted.txt"))).to.equal(false);
        });

        it("does not create a directory outside the target through a symlinked parent directory", function () {
            link(this, outside, pth.join(destination, "link"), true);

            const zip = archive([{ name: "link/sub/" }]);
            expect(() => zip.extractAllTo(destination)).to.throw(IN_THE_WAY);
            expect(fs.existsSync(pth.join(outside, "sub"))).to.equal(false);
        });

        it("still extracts and overwrites regular files", () => {
            fs.mkdirSync(pth.join(destination, "folder"));
            fs.writeFileSync(pth.join(destination, "folder", "a.txt"), "OLD");

            const zip = archive([
                { name: "folder/a.txt", content: "NEW" },
                { name: "folder/sub/b.txt", content: "B" },
                { name: "empty/" }
            ]);
            zip.extractAllTo(destination, true);
            expect(fs.readFileSync(pth.join(destination, "folder", "a.txt"), "utf8")).to.equal("NEW");
            expect(fs.readFileSync(pth.join(destination, "folder", "sub", "b.txt"), "utf8")).to.equal("B");
            expect(fs.statSync(pth.join(destination, "empty")).isDirectory()).to.equal(true);
        });

        it("still extracts into a target directory that is itself reached through a symlink", function () {
            const rootLink = pth.join(root, "dest-link");
            link(this, destination, rootLink, true);

            const zip = archive([{ name: "folder/a.txt", content: "A" }]);
            zip.extractAllTo(rootLink);
            expect(fs.readFileSync(pth.join(destination, "folder", "a.txt"), "utf8")).to.equal("A");
        });
    });

    describe("extractEntryTo()", () => {
        it("does not overwrite a file outside the target through a symlinked entry", function () {
            const victim = pth.join(outside, "victim.txt");
            fs.writeFileSync(victim, "ORIGINAL");
            link(this, victim, pth.join(destination, "victim.txt"), false);

            const zip = archive([{ name: "victim.txt", content: "PWNED" }]);
            expect(() => zip.extractEntryTo("victim.txt", destination, true, true)).to.throw(IN_THE_WAY);
            expect(fs.readFileSync(victim, "utf8")).to.equal("ORIGINAL");
        });

        it("does not overwrite a file outside the target through a symlinked outFileName", function () {
            const victim = pth.join(outside, "victim.txt");
            fs.writeFileSync(victim, "ORIGINAL");
            link(this, victim, pth.join(destination, "renamed.txt"), false);

            const zip = archive([{ name: "a.txt", content: "PWNED" }]);
            expect(() => zip.extractEntryTo("a.txt", destination, false, true, false, "renamed.txt")).to.throw(IN_THE_WAY);
            expect(fs.readFileSync(victim, "utf8")).to.equal("ORIGINAL");
        });

        it("does not write a file outside the target through a symlinked parent directory", function () {
            link(this, outside, pth.join(destination, "link"), true);

            const zip = archive([{ name: "link/planted.txt", content: "PWNED" }]);
            expect(() => zip.extractEntryTo("link/planted.txt", destination, true, false)).to.throw(IN_THE_WAY);
            expect(fs.existsSync(pth.join(outside, "planted.txt"))).to.equal(false);
        });

        it("does not write directory children outside the target through a symlinked parent directory", function () {
            link(this, outside, pth.join(destination, "link"), true);

            const zip = archive([{ name: "link/" }, { name: "link/planted.txt", content: "PWNED" }]);
            expect(() => zip.extractEntryTo("link/", destination, true, true)).to.throw(IN_THE_WAY);
            expect(fs.existsSync(pth.join(outside, "planted.txt"))).to.equal(false);
        });

        it("still extracts regular entries", () => {
            const zip = archive([{ name: "folder/" }, { name: "folder/a.txt", content: "A" }, { name: "b.txt", content: "B" }]);
            zip.extractEntryTo("folder/", destination, true, true);
            zip.extractEntryTo("b.txt", destination, true, true);
            expect(fs.readFileSync(pth.join(destination, "folder", "a.txt"), "utf8")).to.equal("A");
            expect(fs.readFileSync(pth.join(destination, "b.txt"), "utf8")).to.equal("B");
        });
    });

    describe("extractAllToAsync()", () => {
        it("does not overwrite a file outside the target through a symlinked entry (overwrite=true)", function () {
            const victim = pth.join(outside, "victim.txt");
            fs.writeFileSync(victim, "ORIGINAL");
            link(this, victim, pth.join(destination, "victim.txt"), false);

            const zip = archive([{ name: "victim.txt", content: "PWNED" }]);
            return zip.extractAllToAsync(destination, true).then(
                () => {
                    throw new Error("extractAllToAsync() wrote through a symlink inside the target");
                },
                (err) => {
                    expect(err.message).to.match(IN_THE_WAY);
                    expect(fs.readFileSync(victim, "utf8")).to.equal("ORIGINAL");
                }
            );
        });

        it("does not write a file outside the target through a symlinked parent directory", function () {
            link(this, outside, pth.join(destination, "link"), true);

            const zip = archive([{ name: "link/planted.txt", content: "PWNED" }]);
            return zip.extractAllToAsync(destination, false).then(
                () => {
                    throw new Error("extractAllToAsync() wrote through a symlink inside the target");
                },
                (err) => {
                    expect(err.message).to.match(IN_THE_WAY);
                    expect(fs.existsSync(pth.join(outside, "planted.txt"))).to.equal(false);
                }
            );
        });

        it("does not create a directory outside the target through a symlinked parent directory", function () {
            link(this, outside, pth.join(destination, "link"), true);

            const zip = archive([{ name: "link/sub/" }]);
            return zip.extractAllToAsync(destination, false).then(
                () => {
                    throw new Error("extractAllToAsync() created a folder through a symlink inside the target");
                },
                (err) => {
                    expect(err.message).to.match(/Unable to create folder/);
                    expect(fs.existsSync(pth.join(outside, "sub"))).to.equal(false);
                }
            );
        });

        it("still extracts regular files into a target reached through a symlink", function () {
            const rootLink = pth.join(root, "dest-link");
            link(this, destination, rootLink, true);

            const zip = archive([{ name: "folder/" }, { name: "folder/a.txt", content: "A" }]);
            return zip.extractAllToAsync(rootLink, true).then(() => {
                expect(fs.readFileSync(pth.join(destination, "folder", "a.txt"), "utf8")).to.equal("A");
            });
        });
    });

    describe("Utils.assertPathSafe()", () => {
        const utils = new Utils();

        it("rejects a path whose parent component is a symlink", function () {
            link(this, outside, pth.join(destination, "link"), true);
            expect(() => utils.assertPathSafe(destination, pth.join(destination, "link", "a", "b.txt"))).to.throw(IN_THE_WAY);
        });

        it("rejects a path that is itself a symlink", function () {
            link(this, pth.join(outside, "x.txt"), pth.join(destination, "x.txt"), false);
            expect(() => utils.assertPathSafe(destination, pth.join(destination, "x.txt"))).to.throw(IN_THE_WAY);
        });

        it("accepts regular and not yet existing paths below the root", () => {
            fs.mkdirSync(pth.join(destination, "a"));
            expect(() => utils.assertPathSafe(destination, pth.join(destination, "a", "b", "c.txt"))).to.not.throw();
            expect(() => utils.assertPathSafe(destination, destination)).to.not.throw();
        });

        it("does not inspect the root itself or the components above it", function () {
            const rootLink = pth.join(root, "dest-link");
            link(this, destination, rootLink, true);
            expect(() => utils.assertPathSafe(rootLink, pth.join(rootLink, "a.txt"))).to.not.throw();
        });
    });
});
