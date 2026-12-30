import { appendFile, mkdir, readFile, readdir, rename, rm, stat, writeFile } from "node:fs/promises";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { X509Certificate, createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import http$1 from "node:http";
import { promisify } from "node:util";
import { gzip } from "node:zlib";
import net from "node:net";
import tls from "node:tls";
// \0rolldown/runtime.js
var __defProp = Object.defineProperty;
var __exportAll = (all, flags) => {
	let target = Object.setPrototypeOf({}, null);
	for (var name in all) __defProp(target, name, {
		get: all[name],
		enumerable: true
	});
	if (!(flags & 1)) __defProp(target, Symbol.toStringTag, { value: "Module" });
	return flags & 2 ? target : Object.preventExtensions(target);
};
// electron/cert.mjs
var DAY$2 = 864e5;
var der = (tag, ...parts) => {
	const body = Buffer.concat(parts);
	const size = body.length < 128 ? [body.length] : body.length < 256 ? [129, body.length] : [
		130,
		body.length >> 8,
		body.length & 255
	];
	return Buffer.concat([Buffer.from([tag, ...size]), body]);
};
var list$2 = (...parts) => der(48, ...parts);
function oid(text) {
	const [first, second, ...rest] = text.split(".").map(Number);
	const bytes = [first * 40 + second];
	for (const number of rest) {
		const part = [number & 127];
		for (let left = number >> 7; left; left >>= 7) part.unshift(left & 127 | 128);
		bytes.push(...part);
	}
	return der(6, Buffer.from(bytes));
}
var name = (text) => list$2(der(49, list$2(oid("2.5.4.3"), der(12, Buffer.from(text)))));
/** Certificates write dates in two digits for the year until 2049. */
var time = (date) => {
	const text = date.toISOString().replace(/\D/g, "").slice(0, 14) + "Z";
	return date.getUTCFullYear() < 2050 ? der(23, Buffer.from(text.slice(2))) : der(24, Buffer.from(text));
};
var extension = (id, value, critical = false) => list$2(oid(id), ...critical ? [der(1, Buffer.from([255]))] : [], der(4, value));
var pem = (bytes) => `-----BEGIN CERTIFICATE-----\n${bytes.toString("base64").replace(/.{64}(?=.)/g, "$&\n")}\n-----END CERTIFICATE-----\n`;
var ECDSA = list$2(oid("1.2.840.10045.4.3.2"));
var keyId = (spki) => createHash("sha1").update(spki.subarray(-65)).digest();
function issue({ subject, issuer, spki, key, from, until, extensions }) {
	const serial = randomBytes(16);
	serial[0] = serial[0] & 63 | 64;
	const body = list$2(der(160, der(2, Buffer.from([2]))), der(2, serial), ECDSA, name(issuer), list$2(time(from), time(until)), name(subject), spki, der(163, list$2(...extensions)));
	return pem(list$2(body, ECDSA, der(3, Buffer.from([0]), sign("sha256", body, key))));
}
var pair = () => {
	const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
	return {
		spki: publicKey.export({
			type: "spki",
			format: "der"
		}),
		key: privateKey.export({
			type: "pkcs8",
			format: "pem"
		})
	};
};
var AUTHORITY = "Ease Service office";
/** Made once for each office computer. `key` must stay secret. */
function newAuthority(now = Date.now()) {
	const { spki, key } = pair();
	return {
		cert: issue({
			subject: AUTHORITY,
			issuer: AUTHORITY,
			spki,
			key,
			from: /* @__PURE__ */ new Date(now - DAY$2),
			until: new Date(now + 9125 * DAY$2),
			extensions: [
				extension("2.5.29.19", list$2(der(1, Buffer.from([255])), der(2, Buffer.from([0]))), true),
				extension("2.5.29.15", der(3, Buffer.from([1, 6])), true),
				extension("2.5.29.14", der(4, keyId(spki)))
			]
		}),
		key
	};
}
// electron/server.mjs
var squeeze = promisify(gzip);
/** Only someone who is signed in may send more than this. */
var SMALL = 65536;
var MAX_BODY = 33554432;
var TYPES$1 = {
	".html": "text/html; charset=utf-8",
	".js": "text/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8",
	".png": "image/png",
	".svg": "image/svg+xml",
	".json": "application/json",
	".woff2": "font/woff2",
	".txt": "text/plain; charset=utf-8"
};
var SAFE = {
	"X-Content-Type-Options": "nosniff",
	"X-Frame-Options": "DENY",
	"Referrer-Policy": "no-referrer",
	"Cross-Origin-Resource-Policy": "same-origin",
	"Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
};
var NOTICE = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Ease Service</title>
<style>body{font:17px/1.55 system-ui,sans-serif;max-width:32rem;margin:10vh auto;padding:0 1.5rem;color:#1c1b2b;background:#f4f3fa}a{display:block;margin:1rem 0 .4rem;padding:.9rem 1.2rem;border-radius:.9rem;background:#5b45c9;color:#fff;font-weight:600;text-align:center;text-decoration:none}a+p{margin-top:0;font-size:.93rem;opacity:.8}@media(prefers-color-scheme:dark){body{color:#efedfa;background:#14121f}}</style>
<h1>Ease Service</h1><p>You are on the way to your shop's own computer.</p>
<a id="app" href="easeservice://join">Open in the Ease Service app</a><p>For phones and computers that have the app.</p>
<a id="web" href="/">Open in this browser</a><p>The browser will say that the connection is not private, because this computer made its own certificate. Choose Advanced, and then Continue.</p>
<script src="/open.js"><\/script></html>`;
/** What stands after the # never leaves the device, so only the page itself can pass it on. */
var OPEN = "document.getElementById('app').href = 'easeservice://join' + location.hash; document.getElementById('web').href = 'https://' + location.host + '/join' + location.hash;";
var settings = {
	keepAliveTimeout: 75e3,
	headersTimeout: 15e3,
	requestTimeout: 18e4,
	maxHeaderSize: 16384
};
var listen = (server, at, on) => new Promise((resolve, reject) => {
	server.once("error", reject);
	server.listen(at, on, () => {
		server.off("error", reject);
		resolve(server.address()?.port);
	});
});
var print = (authority) => createHash("sha256").update(new X509Certificate(authority.cert).raw).digest("base64url");
/** Where a request came from. What the other side says about itself only counts when a program of ours in between has written it. */
var FROM = {
	network: (request) => (request.socket.remoteAddress ?? "").replace(/^::ffff:/, ""),
	tunnel: (request) => String(request.headers["cf-connecting-ip"] ?? String(request.headers["x-forwarded-for"] ?? "").split(",").at(-1)).trim().slice(0, 45),
	hosted: (request) => String(request.headers["x-forwarded-for"] ?? "").split(",").at(-1).trim().slice(0, 45) || FROM.network(request)
};
/** Answers requests with the files of the app, or with what `ask` says. */
function answering({ dist, authority, ask, setupOrigin = () => "" }) {
	const files = /* @__PURE__ */ new Map();
	function send(request, response, status, type, body, extra = {}) {
		response.writeHead(status, {
			...SAFE,
			"Content-Type": type,
			"Cache-Control": "no-store",
			...extra,
			"Content-Length": body.length
		});
		response.end(request.method === "HEAD" ? void 0 : body);
	}
	const zips = (request) => /\bgzip\b/.test(request.headers["accept-encoding"] ?? "");
	async function page(request, response, name) {
		const target = path.normalize(path.join(dist, name));
		if (!target.startsWith(dist + path.sep)) return send(request, response, 404, TYPES$1[".txt"], Buffer.from("Not found"));
		if (!files.has(target)) {
			const plain = await readFile(target).catch(() => null);
			files.set(target, plain && {
				plain,
				small: /\.(html|js|css|svg|json)$/.test(target) ? await squeeze(plain) : null
			});
		}
		const found = files.get(target);
		if (!found) {
			files.delete(target);
			return send(request, response, 404, TYPES$1[".txt"], Buffer.from("Not found"));
		}
		const zip = found.small && zips(request);
		send(request, response, 200, TYPES$1[path.extname(target)] ?? "application/octet-stream", zip ? found.small : found.plain, {
			...zip ? { "Content-Encoding": "gzip" } : {},
			Vary: "Accept-Encoding",
			"Cache-Control": name.startsWith("assets/") ? "public, max-age=31536000, immutable" : "no-cache"
		});
	}
	/** Hears the rest of a request that is refused. Windows throws the reply away when a connection ends with something unread. */
	const drain = (request) => request.readableEnded ? void 0 : new Promise((resolve) => {
		const timer = setTimeout(resolve, 3e3);
		request.on("close", resolve).on("end", () => {
			clearTimeout(timer);
			resolve();
		}).resume();
	});
	const read = (request, most) => new Promise((resolve, reject) => {
		const parts = [];
		let size = 0;
		request.on("data", (part) => {
			size += part.length;
			if (size > most) {
				parts.length = 0;
				reject(Object.assign(/* @__PURE__ */ new Error("This is too large to send."), { status: 413 }));
			} else parts.push(part);
		});
		request.on("end", () => resolve(Buffer.concat(parts).toString("utf8")));
		request.on("error", reject);
	});
	/** open: without encryption. way: one of FROM. */
	return (open, way) => async (request, response) => {
		const reply = async (status, body) => {
			await drain(request);
			let bytes = Buffer.from(body);
			const zip = bytes.length > 1400 && zips(request);
			if (zip) bytes = await squeeze(bytes);
			send(request, response, status, TYPES$1[".json"], bytes, zip ? { "Content-Encoding": "gzip" } : {});
		};
		try {
			const { pathname } = new URL(request.url, "http://ease");
			const [via, ip] = [way === "network" ? "network" : "internet", FROM[way](request)];
			if (request.method === "POST" && pathname.startsWith("/api/")) {
				if (open) return await reply(403, JSON.stringify({
					ease: 1,
					error: "Open this address with https.",
					code: "failed"
				}));
				if (pathname === "/api/server-setup" && (!setupOrigin() || request.headers.origin !== setupOrigin() || !/^application\/json(?:\s*;|$)/i.test(request.headers["content-type"] ?? ""))) return await reply(403, JSON.stringify({ error: "Open the setup form at the public HTTPS address." }));
				const token = /^Bearer (\S{1,200})$/.exec(request.headers.authorization ?? "")?.[1] ?? "";
				let device = "";
				try {
					device = decodeURIComponent(String(request.headers["x-device"] ?? "")).slice(0, 80);
				} catch {}
				const who = {
					token,
					via,
					ip,
					device
				};
				const large = Number(request.headers["content-length"] ?? 1e400) > SMALL;
				if (large && (await ask({
					path: "/api/known",
					body: "{}",
					...who
				})).status !== 200) return await reply(200, JSON.stringify({
					ease: 1,
					error: "You are signed out. Sign in again.",
					code: "signin"
				}));
				const told = await ask({
					path: pathname,
					body: await read(request, large ? MAX_BODY : SMALL),
					...who
				});
				return await reply(told.status, told.body);
			}
			if (request.method !== "GET" && request.method !== "HEAD") return send(request, response, 405, TYPES$1[".txt"], Buffer.from("Not allowed"));
			if (pathname === "/ca") return send(request, response, 200, "application/x-pem-file", Buffer.from(authority.cert));
			if (open) return pathname === "/open.js" ? send(request, response, 200, TYPES$1[".js"], Buffer.from(OPEN)) : send(request, response, pathname === "/" || pathname.startsWith("/join") ? 200 : 404, TYPES$1[".html"], Buffer.from(NOTICE));
			await page(request, response, [
				"/",
				"/join",
				"/join/"
			].includes(pathname) ? "index.html" : decodeURIComponent(pathname).slice(1));
		} catch (error) {
			if (response.headersSent) return response.destroy();
			await reply(error.status ?? 503, JSON.stringify({
				ease: 1,
				error: error.status ? error.message : "The main device is not ready.",
				code: error.status ? "failed" : "offline"
			})).catch(() => response.destroy());
		}
	};
}
/**
* On a server on the internet, where another program does the encryption: nginx, Caddy, or the web server of a hosting provider.
* It listens once and without encryption, because cPanel gives a program exactly one way in. `address` is the public one, and `well` says whether the shop's data is there.
*/
async function serveBehind({ port, host, dist, authority, ask, address, well, setupPage = (_request, _response) => false }) {
	const answer = answering({
		dist,
		authority,
		ask,
		setupOrigin: address
	})(false, "hosted");
	const text = (response, status, words, extra = {}) => {
		response.writeHead(status, {
			...SAFE,
			"Content-Type": TYPES$1[".txt"],
			"Cache-Control": "no-store",
			...extra
		});
		response.end(words);
	};
	const server = http$1.createServer(settings, (request, response) => {
		const looks = request.method === "GET" || request.method === "HEAD";
		if (looks && request.url === "/health") return text(response, well() ? 200 : 503, well() ? "ok" : "not ready");
		if (/(^|,)\s*http\s*$/i.test(request.headers["x-forwarded-proto"] ?? "")) {
			request.resume();
			return looks && address() ? text(response, 308, "", { Location: address() + (request.url.startsWith("/") && !request.url.startsWith("//") ? request.url : "/") }) : text(response, 403, "Open this address with https.");
		}
		response.setHeader("Strict-Transport-Security", "max-age=31536000");
		if (setupPage(request, response)) return;
		answer(request, response);
	});
	server.maxConnections = 1e3;
	return {
		port: await listen(server, port, host),
		print: print(authority),
		async close() {
			const done = new Promise((resolve) => server.close(resolve));
			server.closeAllConnections();
			await done;
		}
	};
}
// electron/socket.mjs
var TIMEOUT = 2e4;
var SSL_REQUEST = Buffer.from([
	0,
	0,
	0,
	8,
	4,
	210,
	22,
	47
]);
var NO_TLS = "This database does not offer an encrypted connection.";
function once(socket, event) {
	return new Promise((resolve, reject) => {
		const done = (value) => {
			socket.off("error", failed);
			socket.off("close", closed);
			resolve(value);
		};
		const failed = (error) => {
			socket.off(event, done);
			socket.off("close", closed);
			reject(error);
		};
		const closed = () => failed(/* @__PURE__ */ new Error("The database closed the connection."));
		socket.once(event, done).once("error", failed).once("close", closed);
	});
}
/** A MySQL server speaks first. This asks it for encryption and returns its greeting for the client to read. */
async function greet(socket) {
	let greeting = Buffer.alloc(0);
	while (greeting.length < 4 || greeting.length < 4 + greeting.readUIntLE(0, 3)) {
		if (greeting.length > 4096) throw new Error("The server did not reply like a MySQL database.");
		greeting = Buffer.concat([greeting, await once(socket, "data")]);
	}
	const size = greeting.readUIntLE(0, 3);
	if (greeting[4] === 255) throw new Error(greeting.subarray(7, 4 + size).toString().replace(/^#\w{5}/, ""));
	if (greeting[4] !== 10) throw new Error("The server did not reply like a MySQL database.");
	const abilities = greeting.readUInt16LE(greeting.indexOf(0, 5) + 1 + 4 + 8 + 1);
	if (greeting.length !== 4 + size || !(abilities & 2048)) throw Object.assign(/* @__PURE__ */ new Error(NO_TLS), { code: "no-tls" });
	const request = Buffer.alloc(36);
	request.writeUIntLE(32, 0, 3);
	request[3] = 1;
	request.writeUInt32LE(567823, 4);
	request.writeUInt32LE(0x40000000, 8);
	request[12] = 45;
	socket.write(request);
	return greeting;
}
/** @type {import('../src/net/socket.ts').Connect} */
var connect = async ({ host, port, engine, tls: mode, ca, timeout = TIMEOUT }) => {
	let greeting = null;
	let socket = net.connect({
		host,
		port
	});
	socket.setTimeout(timeout, () => socket.destroy(/* @__PURE__ */ new Error("The database took too long to respond.")));
	try {
		await once(socket, "connect");
		socket.setNoDelay(true);
		if (mode !== "off") {
			if (engine === "mysql") greeting = await greet(socket);
			else if (engine !== "web") {
				socket.write(SSL_REQUEST);
				const reply = await once(socket, "data");
				if (reply.length !== 1 || reply[0] !== 83) throw Object.assign(/* @__PURE__ */ new Error(NO_TLS), { code: "no-tls" });
			}
			const secure = tls.connect({
				socket,
				host,
				ca: ca || void 0,
				rejectUnauthorized: mode !== "encrypt",
				minVersion: "TLSv1.2",
				servername: net.isIP(host) ? void 0 : host
			});
			await once(secure, "secureConnect");
			socket = secure;
			socket.setTimeout(timeout, () => socket.destroy(/* @__PURE__ */ new Error("The database took too long to respond.")));
		}
	} catch (error) {
		socket.destroy();
		throw error;
	}
	let failure = null;
	let ended = false;
	let wake = () => {};
	const queue = greeting ? [greeting] : [];
	socket.on("data", (chunk) => {
		queue.push(chunk);
		wake();
	});
	socket.on("error", (error) => {
		failure = error;
		wake();
	});
	socket.on("close", () => {
		ended = true;
		wake();
	});
	return {
		write: (data) => new Promise((resolve, reject) => {
			if (ended) reject(failure ?? /* @__PURE__ */ new Error("The database closed the connection."));
			else socket.write(data, (error) => error ? reject(error) : resolve());
		}),
		async read() {
			while (!queue.length) {
				if (failure) throw failure;
				if (ended) return null;
				await new Promise((resolve) => {
					wake = resolve;
				});
			}
			return new Uint8Array(Buffer.concat(queue.splice(0)));
		},
		async close() {
			socket.end();
			socket.destroySoon?.();
		}
	};
};
// electron/sqlite.mjs
/** Whole numbers have to arrive as such, or SQLite would keep them as 5.0. */
var bind = (value) => typeof value === "number" && Number.isSafeInteger(value) ? BigInt(value) : value;
function openSqlite(path) {
	const db = new DatabaseSync(path, { enableForeignKeyConstraints: true });
	db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000");
	const kept = /* @__PURE__ */ new Map();
	function prepare(sql) {
		let found = kept.get(sql);
		if (found) return found;
		const statement = db.prepare(sql);
		found = {
			statement,
			reads: statement.columns().length > 0
		};
		if (/^\s*(SELECT|INSERT|UPDATE|DELETE|WITH)\b/i.test(sql)) {
			if (kept.size >= 300) kept.delete(kept.keys().next().value);
			kept.set(sql, found);
		}
		return found;
	}
	return {
		run(steps) {
			let result = {
				rows: [],
				id: 0,
				changes: 0
			};
			for (const { sql, params = [] } of steps) {
				const { statement, reads } = prepare(sql);
				if (reads) result = {
					rows: statement.all(...params.map(bind)),
					id: 0,
					changes: 0
				};
				else {
					const { lastInsertRowid, changes } = statement.run(...params.map(bind));
					result = {
						rows: [],
						id: Number(lastInsertRowid),
						changes: Number(changes)
					};
				}
			}
			return result;
		},
		close() {
			kept.clear();
			db.close();
		}
	};
}
// node_modules/@noble/hashes/esm/utils.js
/*! noble-hashes - MIT License (c) 2022 Paul Miller (paulmillr.com) */
/** Checks if something is Uint8Array. Be careful: nodejs Buffer will return true. */
function isBytes(a) {
	return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array";
}
/** Asserts something is positive integer. */
function anumber(n) {
	if (!Number.isSafeInteger(n) || n < 0) throw new Error("positive integer expected, got " + n);
}
/** Asserts something is Uint8Array. */
function abytes(b, ...lengths) {
	if (!isBytes(b)) throw new Error("Uint8Array expected");
	if (lengths.length > 0 && !lengths.includes(b.length)) throw new Error("Uint8Array expected of length " + lengths + ", got length=" + b.length);
}
/** Asserts something is hash */
function ahash(h) {
	if (typeof h !== "function" || typeof h.create !== "function") throw new Error("Hash should be wrapped by utils.createHasher");
	anumber(h.outputLen);
	anumber(h.blockLen);
}
/** Asserts a hash instance has not been destroyed / finished */
function aexists(instance, checkFinished = true) {
	if (instance.destroyed) throw new Error("Hash instance has been destroyed");
	if (checkFinished && instance.finished) throw new Error("Hash#digest() has already been called");
}
/** Asserts output is properly-sized byte array */
function aoutput(out, instance) {
	abytes(out);
	const min = instance.outputLen;
	if (out.length < min) throw new Error("digestInto() expects output buffer of length at least " + min);
}
/** Cast u8 / u16 / u32 to u32. */
function u32(arr) {
	return new Uint32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
}
/** Zeroize a byte array. Warning: JS provides no guarantees. */
function clean$1(...arrays) {
	for (let i = 0; i < arrays.length; i++) arrays[i].fill(0);
}
/** Create DataView of an array for easy byte-level manipulation. */
function createView(arr) {
	return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
}
/** The rotate right (circular right shift) operation for uint32 */
function rotr(word, shift) {
	return word << 32 - shift | word >>> shift;
}
/** The rotate left (circular left shift) operation for uint32 */
function rotl(word, shift) {
	return word << shift | word >>> 32 - shift >>> 0;
}
/** The byte swap operation for uint32 */
function byteSwap(word) {
	return word << 24 & 0xff000000 | word << 8 & 0xff0000 | word >>> 8 & 65280 | word >>> 24 & 255;
}
/** In place byte swap for Uint32Array */
function byteSwap32(arr) {
	for (let i = 0; i < arr.length; i++) arr[i] = byteSwap(arr[i]);
	return arr;
}
var swap32IfBE = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)() ? (u) => u : byteSwap32;
/**
* There is no setImmediate in browser and setTimeout is slow.
* Call of async fn will return Promise, which will be fullfiled only on
* next scheduler queue processing step and this is exactly what we need.
*/
var nextTick = async () => {};
/** Returns control to thread each 'tick' ms to avoid blocking. */
async function asyncLoop(iters, tick, cb) {
	let ts = Date.now();
	for (let i = 0; i < iters; i++) {
		cb(i);
		const diff = Date.now() - ts;
		if (diff >= 0 && diff < tick) continue;
		await /* @__PURE__ */ nextTick();
		ts += diff;
	}
}
/**
* Converts string to bytes using UTF8 encoding.
* @example utf8ToBytes('abc') // Uint8Array.from([97, 98, 99])
*/
function utf8ToBytes(str) {
	if (typeof str !== "string") throw new Error("string expected");
	return new Uint8Array(new TextEncoder().encode(str));
}
/**
* Normalizes (non-hex) string or Uint8Array to Uint8Array.
* Warning: when Uint8Array is passed, it would NOT get copied.
* Keep in mind for future mutable operations.
*/
function toBytes(data) {
	if (typeof data === "string") data = utf8ToBytes(data);
	abytes(data);
	return data;
}
/**
* Helper for KDFs: consumes uint8array or string.
* When string is passed, does utf8 decoding, using TextDecoder.
*/
function kdfInputToBytes(data) {
	if (typeof data === "string") data = utf8ToBytes(data);
	abytes(data);
	return data;
}
function checkOpts(defaults, opts) {
	if (opts !== void 0 && {}.toString.call(opts) !== "[object Object]") throw new Error("options should be object or undefined");
	return Object.assign(defaults, opts);
}
/** For runtime check if class implements interface */
var Hash = class {};
/** Wraps hash function, creating an interface on top of it */
function createHasher(hashCons) {
	const hashC = (msg) => hashCons().update(toBytes(msg)).digest();
	const tmp = hashCons();
	hashC.outputLen = tmp.outputLen;
	hashC.blockLen = tmp.blockLen;
	hashC.create = () => hashCons();
	return hashC;
}
// node_modules/@noble/hashes/esm/hmac.js
/**
* HMAC: RFC2104 message authentication code.
* @module
*/
var HMAC = class extends Hash {
	constructor(hash, _key) {
		super();
		this.finished = false;
		this.destroyed = false;
		ahash(hash);
		const key = toBytes(_key);
		this.iHash = hash.create();
		if (typeof this.iHash.update !== "function") throw new Error("Expected instance of class which extends utils.Hash");
		this.blockLen = this.iHash.blockLen;
		this.outputLen = this.iHash.outputLen;
		const blockLen = this.blockLen;
		const pad = new Uint8Array(blockLen);
		pad.set(key.length > blockLen ? hash.create().update(key).digest() : key);
		for (let i = 0; i < pad.length; i++) pad[i] ^= 54;
		this.iHash.update(pad);
		this.oHash = hash.create();
		for (let i = 0; i < pad.length; i++) pad[i] ^= 106;
		this.oHash.update(pad);
		clean$1(pad);
	}
	update(buf) {
		aexists(this);
		this.iHash.update(buf);
		return this;
	}
	digestInto(out) {
		aexists(this);
		abytes(out, this.outputLen);
		this.finished = true;
		this.iHash.digestInto(out);
		this.oHash.update(out);
		this.oHash.digestInto(out);
		this.destroy();
	}
	digest() {
		const out = new Uint8Array(this.oHash.outputLen);
		this.digestInto(out);
		return out;
	}
	_cloneInto(to) {
		to || (to = Object.create(Object.getPrototypeOf(this), {}));
		const { oHash, iHash, finished, destroyed, blockLen, outputLen } = this;
		to = to;
		to.finished = finished;
		to.destroyed = destroyed;
		to.blockLen = blockLen;
		to.outputLen = outputLen;
		to.oHash = oHash._cloneInto(to.oHash);
		to.iHash = iHash._cloneInto(to.iHash);
		return to;
	}
	clone() {
		return this._cloneInto();
	}
	destroy() {
		this.destroyed = true;
		this.oHash.destroy();
		this.iHash.destroy();
	}
};
/**
* HMAC: RFC2104 message authentication code.
* @param hash - function that would be used e.g. sha256
* @param key - message key
* @param message - message data
* @example
* import { hmac } from '@noble/hashes/hmac';
* import { sha256 } from '@noble/hashes/sha2';
* const mac1 = hmac(sha256, 'key', 'message');
*/
var hmac$1 = (hash, key, message) => new HMAC(hash, key).update(message).digest();
hmac$1.create = (hash, key) => new HMAC(hash, key);
// node_modules/@noble/hashes/esm/_md.js
/**
* Internal Merkle-Damgard hash utils.
* @module
*/
/** Polyfill for Safari 14. https://caniuse.com/mdn-javascript_builtins_dataview_setbiguint64 */
function setBigUint64(view, byteOffset, value, isLE) {
	if (typeof view.setBigUint64 === "function") return view.setBigUint64(byteOffset, value, isLE);
	const _32n = BigInt(32);
	const _u32_max = BigInt(0xffffffff);
	const wh = Number(value >> _32n & _u32_max);
	const wl = Number(value & _u32_max);
	const h = isLE ? 4 : 0;
	const l = isLE ? 0 : 4;
	view.setUint32(byteOffset + h, wh, isLE);
	view.setUint32(byteOffset + l, wl, isLE);
}
/** Choice: a ? b : c */
function Chi(a, b, c) {
	return a & b ^ ~a & c;
}
/** Majority function, true if any two inputs is true. */
function Maj(a, b, c) {
	return a & b ^ a & c ^ b & c;
}
/**
* Merkle-Damgard hash construction base class.
* Could be used to create MD5, RIPEMD, SHA1, SHA2.
*/
var HashMD = class extends Hash {
	constructor(blockLen, outputLen, padOffset, isLE) {
		super();
		this.finished = false;
		this.length = 0;
		this.pos = 0;
		this.destroyed = false;
		this.blockLen = blockLen;
		this.outputLen = outputLen;
		this.padOffset = padOffset;
		this.isLE = isLE;
		this.buffer = new Uint8Array(blockLen);
		this.view = createView(this.buffer);
	}
	update(data) {
		aexists(this);
		data = toBytes(data);
		abytes(data);
		const { view, buffer, blockLen } = this;
		const len = data.length;
		for (let pos = 0; pos < len;) {
			const take = Math.min(blockLen - this.pos, len - pos);
			if (take === blockLen) {
				const dataView = createView(data);
				for (; blockLen <= len - pos; pos += blockLen) this.process(dataView, pos);
				continue;
			}
			buffer.set(data.subarray(pos, pos + take), this.pos);
			this.pos += take;
			pos += take;
			if (this.pos === blockLen) {
				this.process(view, 0);
				this.pos = 0;
			}
		}
		this.length += data.length;
		this.roundClean();
		return this;
	}
	digestInto(out) {
		aexists(this);
		aoutput(out, this);
		this.finished = true;
		const { buffer, view, blockLen, isLE } = this;
		let { pos } = this;
		buffer[pos++] = 128;
		clean$1(this.buffer.subarray(pos));
		if (this.padOffset > blockLen - pos) {
			this.process(view, 0);
			pos = 0;
		}
		for (let i = pos; i < blockLen; i++) buffer[i] = 0;
		setBigUint64(view, blockLen - 8, BigInt(this.length * 8), isLE);
		this.process(view, 0);
		const oview = createView(out);
		const len = this.outputLen;
		if (len % 4) throw new Error("_sha2: outputLen should be aligned to 32bit");
		const outLen = len / 4;
		const state = this.get();
		if (outLen > state.length) throw new Error("_sha2: outputLen bigger than state");
		for (let i = 0; i < outLen; i++) oview.setUint32(4 * i, state[i], isLE);
	}
	digest() {
		const { buffer, outputLen } = this;
		this.digestInto(buffer);
		const res = buffer.slice(0, outputLen);
		this.destroy();
		return res;
	}
	_cloneInto(to) {
		to || (to = new this.constructor());
		to.set(...this.get());
		const { blockLen, buffer, length, finished, destroyed, pos } = this;
		to.destroyed = destroyed;
		to.finished = finished;
		to.length = length;
		to.pos = pos;
		if (length % blockLen) to.buffer.set(buffer);
		return to;
	}
	clone() {
		return this._cloneInto();
	}
};
/**
* Initial SHA-2 state: fractional parts of square roots of first 16 primes 2..53.
* Check out `test/misc/sha2-gen-iv.js` for recomputation guide.
*/
/** Initial SHA256 state. Bits 0..32 of frac part of sqrt of primes 2..19 */
var SHA256_IV = /* @__PURE__ */ Uint32Array.from([
	0x6a09e667,
	0xbb67ae85,
	0x3c6ef372,
	0xa54ff53a,
	0x510e527f,
	0x9b05688c,
	528734635,
	0x5be0cd19
]);
// node_modules/@noble/hashes/esm/sha2.js
/**
* SHA2 hash function. A.k.a. sha256, sha384, sha512, sha512_224, sha512_256.
* SHA256 is the fastest hash implementable in JS, even faster than Blake3.
* Check out [RFC 4634](https://datatracker.ietf.org/doc/html/rfc4634) and
* [FIPS 180-4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf).
* @module
*/
/**
* Round constants:
* First 32 bits of fractional parts of the cube roots of the first 64 primes 2..311)
*/
var SHA256_K = /* @__PURE__ */ Uint32Array.from([
	0x428a2f98,
	0x71374491,
	0xb5c0fbcf,
	0xe9b5dba5,
	961987163,
	0x59f111f1,
	0x923f82a4,
	0xab1c5ed5,
	0xd807aa98,
	310598401,
	607225278,
	0x550c7dc3,
	0x72be5d74,
	0x80deb1fe,
	0x9bdc06a7,
	0xc19bf174,
	0xe49b69c1,
	0xefbe4786,
	0xfc19dc6,
	604807628,
	770255983,
	0x4a7484aa,
	0x5cb0a9dc,
	0x76f988da,
	0x983e5152,
	0xa831c66d,
	0xb00327c8,
	0xbf597fc7,
	0xc6e00bf3,
	0xd5a79147,
	0x6ca6351,
	338241895,
	666307205,
	773529912,
	0x4d2c6dfc,
	0x53380d13,
	0x650a7354,
	0x766a0abb,
	0x81c2c92e,
	0x92722c85,
	0xa2bfe8a1,
	0xa81a664b,
	0xc24b8b70,
	0xc76c51a3,
	0xd192e819,
	0xd6990624,
	0xf40e3585,
	275423344,
	430227734,
	506948616,
	659060556,
	883997877,
	958139571,
	0x4ed8aa4a,
	0x5b9cca4f,
	0x682e6ff3,
	0x748f82ee,
	0x78a5636f,
	0x84c87814,
	0x8cc70208,
	0x90befffa,
	0xa4506ceb,
	0xbef9a3f7,
	0xc67178f2
]);
/** Reusable temporary buffer. "W" comes straight from spec. */
var SHA256_W = /* @__PURE__ */ new Uint32Array(64);
var SHA256 = class extends HashMD {
	constructor(outputLen = 32) {
		super(64, outputLen, 8, false);
		this.A = SHA256_IV[0] | 0;
		this.B = SHA256_IV[1] | 0;
		this.C = SHA256_IV[2] | 0;
		this.D = SHA256_IV[3] | 0;
		this.E = SHA256_IV[4] | 0;
		this.F = SHA256_IV[5] | 0;
		this.G = SHA256_IV[6] | 0;
		this.H = SHA256_IV[7] | 0;
	}
	get() {
		const { A, B, C, D, E, F, G, H } = this;
		return [
			A,
			B,
			C,
			D,
			E,
			F,
			G,
			H
		];
	}
	set(A, B, C, D, E, F, G, H) {
		this.A = A | 0;
		this.B = B | 0;
		this.C = C | 0;
		this.D = D | 0;
		this.E = E | 0;
		this.F = F | 0;
		this.G = G | 0;
		this.H = H | 0;
	}
	process(view, offset) {
		for (let i = 0; i < 16; i++, offset += 4) SHA256_W[i] = view.getUint32(offset, false);
		for (let i = 16; i < 64; i++) {
			const W15 = SHA256_W[i - 15];
			const W2 = SHA256_W[i - 2];
			const s0 = rotr(W15, 7) ^ rotr(W15, 18) ^ W15 >>> 3;
			const s1 = rotr(W2, 17) ^ rotr(W2, 19) ^ W2 >>> 10;
			SHA256_W[i] = s1 + SHA256_W[i - 7] + s0 + SHA256_W[i - 16] | 0;
		}
		let { A, B, C, D, E, F, G, H } = this;
		for (let i = 0; i < 64; i++) {
			const sigma1 = rotr(E, 6) ^ rotr(E, 11) ^ rotr(E, 25);
			const T1 = H + sigma1 + Chi(E, F, G) + SHA256_K[i] + SHA256_W[i] | 0;
			const T2 = (rotr(A, 2) ^ rotr(A, 13) ^ rotr(A, 22)) + Maj(A, B, C) | 0;
			H = G;
			G = F;
			F = E;
			E = D + T1 | 0;
			D = C;
			C = B;
			B = A;
			A = T1 + T2 | 0;
		}
		A = A + this.A | 0;
		B = B + this.B | 0;
		C = C + this.C | 0;
		D = D + this.D | 0;
		E = E + this.E | 0;
		F = F + this.F | 0;
		G = G + this.G | 0;
		H = H + this.H | 0;
		this.set(A, B, C, D, E, F, G, H);
	}
	roundClean() {
		clean$1(SHA256_W);
	}
	destroy() {
		this.set(0, 0, 0, 0, 0, 0, 0, 0);
		clean$1(this.buffer);
	}
};
/**
* SHA2-256 hash function from RFC 4634.
*
* It is the fastest JS hash, even faster than Blake3.
* To break sha256 using birthday attack, attackers need to try 2^128 hashes.
* BTC network is doing 2^70 hashes/sec (2^95 hashes/year) as per 2025.
*/
var sha256 = /* @__PURE__ */ createHasher(() => new SHA256());
// src/core/time.ts
var zones = /* @__PURE__ */ new Map();
function zone(name) {
	let found = zones.get(name);
	if (!found) {
		const make = (timeZone) => new Intl.DateTimeFormat("en-CA", {
			timeZone,
			year: "numeric",
			month: "2-digit",
			day: "2-digit",
			hour: "2-digit",
			minute: "2-digit",
			second: "2-digit",
			hourCycle: "h23"
		});
		try {
			found = make(name);
		} catch {
			found = make("Asia/Kolkata");
		}
		zones.set(name, found);
	}
	return found;
}
var isZone = (name) => {
	try {
		new Intl.DateTimeFormat("en", { timeZone: name });
		return Boolean(name);
	} catch {
		return false;
	}
};
function moment(timeZone, at = /* @__PURE__ */ new Date()) {
	const part = Object.fromEntries(zone(timeZone).formatToParts(at).map(({ type, value }) => [type, value]));
	return `${part.year}-${part.month}-${part.day} ${part.hour}:${part.minute}:${part.second}`;
}
var utc = (at = /* @__PURE__ */ new Date()) => at.toISOString().slice(0, 19).replace("T", " ");
var two = (n) => String(n).padStart(2, "0");
var DAY$1 = 864e5;
var stamp = (day) => Date.parse(`${day}T00:00:00Z`);
var text$2 = (time) => new Date(time).toISOString().slice(0, 10);
/** The day in a text, or null. 31 February is not one. */
function day(value) {
	const found = /^(\d{4})-(\d{2})-(\d{2})/.exec(String(value ?? ""))?.[0];
	if (!found) return null;
	const time = stamp(found);
	return !Number.isNaN(time) && text$2(time) === found ? found : null;
}
var addDays = (from, days) => text$2(stamp(from) + days * DAY$1);
var daysBetween = (from, to) => Math.round((stamp(to) - stamp(from)) / DAY$1);
/** Monday is 0 and Sunday 6. */
var weekday = (value) => (new Date(stamp(value)).getUTCDay() + 6) % 7;
var monthDays = (month) => {
	const [year, number] = month.split("-").map(Number);
	return new Date(Date.UTC(year, number, 0)).getUTCDate();
};
function monthsLater(from, months) {
	const [year, month, date] = from.split("-").map(Number);
	const at = year * 12 + month - 1 + months;
	const next = `${Math.floor(at / 12)}-${two(at % 12 + 1)}`;
	return `${next}-${two(Math.min(date, monthDays(next)))}`;
}
var nextMonth = (month) => monthsLater(`${month}-01`, 1).slice(0, 7);
var lastMonth = (month) => monthsLater(`${month}-01`, -1).slice(0, 7);
var isMonth = (value) => /^20\d\d-(0[1-9]|1[0-2])$/.test(String(value));
var MONTHS = [
	"January",
	"February",
	"March",
	"April",
	"May",
	"June",
	"July",
	"August",
	"September",
	"October",
	"November",
	"December"
];
var DAYS = [
	"Monday",
	"Tuesday",
	"Wednesday",
	"Thursday",
	"Friday",
	"Saturday",
	"Sunday"
];
var monthName = (month) => `${MONTHS[Number(month.slice(5, 7)) - 1]} ${month.slice(0, 4)}`;
/** 5 Jan 2027, or with the time: 5 Jan 2027, 14:30. */
function nice(value, withTime = false) {
	const whole = String(value ?? "");
	const found = day(whole);
	if (!found) return whole;
	const out = `${Number(found.slice(8))} ${MONTHS[Number(found.slice(5, 7)) - 1].slice(0, 3)} ${found.slice(0, 4)}`;
	return withTime && whole.length > 10 ? `${out}, ${whole.slice(11, 16)}` : out;
}
/** Minutes since midnight of 'HH:MM'. */
var minutes = (clock) => Number(clock.slice(0, 2)) * 60 + Number(clock.slice(3, 5));
/** Minutes between two clock times. An earlier end means the shift ran past midnight. */
var worked = (start, end) => start && end ? (minutes(end) - minutes(start) + 1440) % 1440 : 0;
var isClock = (value) => /^([01]\d|2[0-3]):[0-5]\d$/.test(value);
// src/core/util.ts
/** A problem to show to the person using the app. Undoes the current write. */
var UserError = class extends Error {
	/** 'signin' asks to sign in again, 'denied' is about rights, 'missing' about a record that is gone. */
	code;
	constructor(message, code = "user") {
		super(message);
		this.name = "UserError";
		this.code = code;
	}
};
var denied = () => new UserError("Your user group does not allow this. Ask an administrator if you need it.", "denied");
var missing = (what = "record") => new UserError(`That ${what} does not exist. It may have been deleted.`, "missing");
var round = (value, places = 2) => {
	const unit = 10 ** places;
	const scaled = value * unit;
	return Math.round(scaled + Math.sign(scaled) * 1e-7) / unit || 0;
};
function number(text, name = "Number", { low = 0, high = 1e12, blank } = {}) {
	const plain = String(text ?? "").trim().replaceAll(",", "");
	if (!plain && blank !== void 0) return blank;
	const value = /^[-+]?(\d+\.?\d*|\.\d+)$/.test(plain) ? Number(plain) : NaN;
	if (!Number.isFinite(value)) throw new UserError(`${name} must be a number.`);
	if (value < low || value > high) throw new UserError(`${name} must be ${value < low ? `at least ${low}` : "a smaller number"}.`);
	return round(value, 4);
}
function whole(text, name = "Number", limits = {}) {
	const value = number(text, name, {
		high: 1e9,
		...limits
	});
	if (!Number.isInteger(value)) throw new UserError(`${name} must be a whole number.`);
	return value;
}
var qty = (value) => String(round(Number(value) || 0, 4));
var SYMBOLS = {
	INR: "₹",
	USD: "$",
	EUR: "€",
	GBP: "£",
	AED: "AED ",
	NPR: "Rs ",
	BDT: "৳",
	LKR: "Rs "
};
var CURRENCIES = Object.keys(SYMBOLS);
function money(amount, currency = "INR") {
	const value = round(Number(amount) || 0);
	const [units, cents] = Math.abs(value).toFixed(2).split(".");
	const grouped = currency === "INR" && units.length > 3 ? `${units.slice(0, -3).replace(/\B(?=(\d\d)+$)/g, ",")},${units.slice(-3)}` : units.replace(/\B(?=(\d{3})+$)/g, ",");
	return `${value < 0 ? "-" : ""}${SYMBOLS[currency] ?? `${currency} `}${grouped}${cents === "00" ? "" : `.${cents}`}`;
}
var text$1 = (value, limit = 4e3) => String(value ?? "").replaceAll("\0", "").trim().slice(0, limit);
function need(value, label, limit = 4e3) {
	const found = text$1(value, limit);
	if (!found) throw new UserError(`${label} is required.`);
	return found;
}
function choice(value, options, label, blank) {
	const found = text$1(value) || blank;
	if (!options.includes(found)) throw new UserError(`Choose a valid ${label}.`);
	return found;
}
var like = (value) => `%${value.replace(/[\\%_]/g, "\\$&")}%`;
/** GJ-05 AB 1234 and gj05ab1234 are the same number. */
var serialKey = (value) => String(value ?? "").replace(/[^\p{L}\p{N}]/gu, "").toUpperCase();
var phoneKey = (value) => {
	const digits = String(value ?? "").replace(/\D/g, "");
	return digits.length >= 10 ? digits.slice(-10) : digits;
};
var json = (value, blank) => {
	try {
		return value ? JSON.parse(String(value)) : blank;
	} catch {
		return blank;
	}
};
var hex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
var base64url = (bytes) => btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join("")).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
var random = (size) => crypto.getRandomValues(new Uint8Array(size));
var newToken = (size = 32) => base64url(random(size));
// src/core/kinds.ts
var TYPES = {
	text: "Text",
	number: "Number",
	date: "Date",
	choice: "Choice"
};
var f = (key, label, { type = "text", per = "asset", unit = "", options = "", remind = 0, reading = 0 } = {}) => ({
	key,
	label,
	type,
	per,
	unit,
	options: options.split("|").filter(Boolean),
	remind,
	reading
});
var ODOMETER = f("odometer", "Odometer", {
	type: "number",
	per: "visit",
	unit: "km",
	reading: 1
});
var FUEL = f("fuel", "Fuel level", {
	type: "choice",
	per: "visit",
	options: "Empty|Quarter|Half|Three quarters|Full"
});
var FUEL_TYPE = f("fuel_type", "Fuel type", {
	type: "choice",
	options: "Petrol|Diesel|CNG|Electric|Hybrid"
});
var CHASSIS = f("chassis", "Chassis / VIN number");
var INSURANCE = f("insurance", "Insurance valid until", {
	type: "date",
	remind: 15
});
var PUC = f("puc", "PUC valid until", {
	type: "date",
	remind: 7
});
var CONDITION = f("condition", "Condition when received", { per: "visit" });
var WARRANTY = f("warranty", "Warranty until", { type: "date" });
var BACKUP = f("backup", "Keep the data?", {
	type: "choice",
	per: "visit",
	options: "Yes, keep all data|No, may be erased|Ask first"
});
var PLACE = f("place", "Where it is installed");
var PRESETS = [
	[
		"car",
		"Car",
		"Cars",
		"Make",
		"Model",
		"Registration number",
		6,
		1e4,
		[
			ODOMETER,
			FUEL,
			FUEL_TYPE,
			CHASSIS,
			INSURANCE,
			PUC,
			CONDITION
		],
		"Spare wheel|Jack and tools|Documents|Music system|Floor mats|Valuables taken out"
	],
	[
		"bike",
		"Two-wheeler",
		"Two-wheelers",
		"Make",
		"Model",
		"Registration number",
		3,
		3e3,
		[
			ODOMETER,
			FUEL,
			FUEL_TYPE,
			CHASSIS,
			INSURANCE,
			PUC,
			CONDITION
		],
		"Tool kit|Documents|Mirrors|Helmet|Seat cover"
	],
	[
		"heavy",
		"Truck / tractor",
		"Trucks and tractors",
		"Make",
		"Model",
		"Registration number",
		3,
		1e4,
		[
			f("odometer", "Odometer or hours", {
				type: "number",
				per: "visit",
				reading: 1
			}),
			FUEL,
			CHASSIS,
			INSURANCE,
			PUC,
			f("fitness", "Fitness valid until", {
				type: "date",
				remind: 15
			})
		],
		"Spare wheel|Tools|Documents|Battery"
	],
	[
		"bicycle",
		"Bicycle",
		"Bicycles",
		"Brand",
		"Model",
		"Frame number",
		6,
		0,
		[CONDITION],
		"Lock|Lights|Bottle holder|Bell"
	],
	[
		"printer",
		"Printer",
		"Printers",
		"Brand",
		"Model",
		"Serial number",
		6,
		0,
		[f("pages", "Page counter", {
			type: "number",
			per: "visit",
			unit: "pages"
		}), WARRANTY],
		"Power cable|Data cable|Toner or cartridge|Paper tray"
	],
	[
		"computer",
		"Computer / laptop",
		"Computers",
		"Brand",
		"Model",
		"Serial number",
		6,
		0,
		[
			f("specs", "Processor, memory, storage"),
			CONDITION,
			BACKUP,
			WARRANTY
		],
		"Charger|Battery|Bag|Hard disk|Mouse"
	],
	[
		"mobile",
		"Mobile / tablet",
		"Mobiles",
		"Brand",
		"Model",
		"IMEI or serial",
		0,
		0,
		[
			f("colour", "Colour"),
			CONDITION,
			BACKUP,
			WARRANTY
		],
		"SIM card|Memory card|Charger|Cover|Switches on"
	],
	[
		"tv",
		"TV / electronics",
		"Electronics",
		"Brand",
		"Model",
		"Serial number",
		0,
		0,
		[
			f("size", "Size"),
			CONDITION,
			WARRANTY
		],
		"Remote|Stand|Power cable|Wall mount"
	],
	[
		"ac",
		"Air conditioner",
		"Air conditioners",
		"Brand",
		"Model",
		"Serial number",
		4,
		0,
		[
			f("type", "Type", {
				type: "choice",
				options: "Split|Window|Cassette|Ducted|Portable"
			}),
			f("tons", "Capacity", {
				type: "number",
				unit: "ton"
			}),
			PLACE,
			WARRANTY
		],
		"Remote|Outdoor unit|Stabiliser"
	],
	[
		"purifier",
		"Water purifier",
		"Water purifiers",
		"Brand",
		"Model",
		"Serial number",
		3,
		0,
		[
			f("tds", "Water TDS", {
				type: "number",
				per: "visit",
				unit: "ppm"
			}),
			f("filter", "Filters changed on", {
				type: "date",
				per: "visit"
			}),
			WARRANTY
		],
		"Adaptor|Tap|Pre-filter"
	],
	[
		"appliance",
		"Home appliance",
		"Home appliances",
		"Brand",
		"Model",
		"Serial number",
		6,
		0,
		[
			f("type", "Type", {
				type: "choice",
				options: "Refrigerator|Washing machine|Microwave|Geyser|Mixer|Fan|Vacuum cleaner|Other"
			}),
			CONDITION,
			WARRANTY
		],
		"Power cable|Remote|Trays and parts"
	],
	[
		"cctv",
		"CCTV / network",
		"CCTV and networks",
		"Brand",
		"Model",
		"Serial number",
		6,
		0,
		[
			f("cameras", "Number of cameras", { type: "number" }),
			PLACE,
			WARRANTY
		],
		"Recorder|Hard disk|Power supply|Router"
	],
	[
		"power",
		"Inverter / battery / UPS",
		"Inverters and batteries",
		"Brand",
		"Model",
		"Serial number",
		3,
		0,
		[
			f("capacity", "Capacity", {
				type: "number",
				unit: "Ah / VA"
			}),
			f("bought", "Bought on", { type: "date" }),
			WARRANTY
		],
		"Battery|Cables|Trolley"
	],
	[
		"machine",
		"Machine / tool",
		"Machines and tools",
		"Make",
		"Model",
		"Machine number",
		3,
		500,
		[
			f("hours", "Running hours", {
				type: "number",
				per: "visit",
				unit: "hours",
				reading: 1
			}),
			PLACE,
			WARRANTY
		],
		"Manual|Accessories|Power cable"
	],
	[
		"site",
		"House / site",
		"Houses and sites",
		"Type of place",
		"Area or room",
		"Flat or meter number",
		0,
		0,
		[f("access", "How to get in", { per: "visit" })],
		"Tools needed|Material needed|Keys received"
	],
	[
		"general",
		"Item",
		"Items",
		"Brand",
		"Name",
		"Item number",
		0,
		0,
		[CONDITION],
		""
	]
];
/** [key, name, note, kinds, usual services: [name, kind, months until the next one]] */
var TRADES = [
	[
		"auto",
		"Car and bike garage",
		"Cars, two-wheelers, trucks",
		["car", "bike"],
		[
			[
				"General service",
				"",
				0
			],
			[
				"Oil change",
				"",
				6
			],
			[
				"Wheel alignment",
				"car",
				6
			],
			[
				"Brake service",
				"",
				12
			],
			[
				"AC service",
				"car",
				12
			],
			[
				"Washing",
				"",
				0
			]
		]
	],
	[
		"printer",
		"Printer and computer service",
		"Printers, laptops, networks",
		["printer", "computer"],
		[
			[
				"Printer service",
				"printer",
				6
			],
			[
				"Toner refill",
				"printer",
				0
			],
			[
				"Computer service",
				"computer",
				6
			],
			[
				"Windows installation",
				"computer",
				0
			],
			[
				"Data recovery",
				"computer",
				0
			]
		]
	],
	[
		"mobile",
		"Mobile and electronics repair",
		"Phones, tablets, TVs",
		["mobile", "tv"],
		[
			[
				"Screen replacement",
				"mobile",
				0
			],
			[
				"Battery replacement",
				"mobile",
				0
			],
			[
				"Software update",
				"mobile",
				0
			],
			[
				"TV repair",
				"tv",
				0
			]
		]
	],
	[
		"home",
		"Home appliances, AC and RO",
		"Visits at the customer's home",
		[
			"ac",
			"purifier",
			"appliance"
		],
		[
			[
				"AC service",
				"ac",
				4
			],
			[
				"AC gas filling",
				"ac",
				0
			],
			[
				"RO service",
				"purifier",
				3
			],
			[
				"Filter change",
				"purifier",
				6
			],
			[
				"Appliance repair",
				"appliance",
				0
			]
		]
	],
	[
		"electric",
		"CCTV, electrical and inverter",
		"Installations and maintenance",
		[
			"cctv",
			"power",
			"site"
		],
		[
			[
				"CCTV maintenance",
				"cctv",
				6
			],
			[
				"Battery water top-up",
				"power",
				3
			],
			[
				"Installation",
				"",
				0
			],
			[
				"Electrical work",
				"site",
				0
			]
		]
	],
	[
		"cycle",
		"Bicycle shop",
		"Bicycles",
		["bicycle"],
		[[
			"Full service",
			"bicycle",
			6
		], [
			"Puncture repair",
			"bicycle",
			0
		]]
	],
	[
		"machine",
		"Machines and workshop",
		"Machines, tools, generators",
		["machine"],
		[[
			"Preventive maintenance",
			"machine",
			3
		], [
			"Breakdown repair",
			"machine",
			0
		]]
	],
	[
		"small",
		"Any small service",
		"Plumbing, tailoring, repairs, visits",
		["general"],
		[[
			"Repair",
			"",
			0
		], [
			"Visit charge",
			"",
			0
		]]
	]
];
/** The same rows on every device, so they need no matching up when devices sync. */
async function seed(db) {
	for (const [sort, [key, name, plural, brand, model, serial, months, reading, fields, checks]] of PRESETS.entries()) await db.later("INSERT OR IGNORE INTO asset_kinds(key,name,plural,brand_label,model_label,serial_label,fields,checklist,remind_months,remind_reading,sort,active) VALUES(?,?,?,?,?,?,?,?,?,?,?,0)", [
		key,
		name,
		plural,
		brand,
		model,
		serial,
		JSON.stringify(fields),
		JSON.stringify(checks.split("|").filter(Boolean)),
		months,
		reading,
		sort
	]);
}
/** Switches on what the chosen trades need, and puts their usual services in the price list. */
async function choose(c, trades) {
	const picked = TRADES.filter(([key]) => trades.includes(key));
	if (!picked.length) throw new UserError("Choose what your shop works on.");
	await seed(c.db);
	await c.db.run("UPDATE asset_kinds SET active=0");
	for (const [, , , keys, services] of picked) {
		for (const key of keys) await c.db.run("UPDATE asset_kinds SET active=1 WHERE key=?", [key]);
		for (const [name, kind, months] of services) if (!await c.db.one("SELECT 1 FROM services WHERE name=? COLLATE NOCASE", [name])) await c.db.add("services", {
			name,
			kind,
			remind_months: months
		});
	}
	await c.reload();
}
var unpack$1 = (row) => ({
	...row,
	fields: json(row.fields, []),
	checklist: json(row.checklist, [])
});
function active(c) {
	const on = c.kinds.filter((kind) => kind.active);
	return on.length ? on : c.kinds.filter((kind) => kind.key === "general");
}
/** The kind of an item. Items from before kinds existed use the shop's first one. */
var kindOf = (c, key) => c.kinds.find((kind) => kind.key === key) ?? active(c)[0];
/** What this shop calls the things it works on: "Car" for a garage, "Item" when it works on several kinds. */
function thing(c, plural = false) {
	const on = active(c);
	return on.length === 1 ? on[0][plural ? "plural" : "name"] : plural ? "Items" : "Item";
}
/** Checks what was typed into a kind's own fields. */
function readFields(kind, typed) {
	const data = {};
	for (const field of kind.fields) {
		const value = text$1(typed?.[field.key], 500);
		if (!value) continue;
		if (field.type === "date" && !day(value)) throw new UserError(`${field.label} is not a valid date.`);
		if (field.type === "choice" && !field.options.includes(value)) throw new UserError(`Choose ${field.label.toLowerCase()} from the list.`);
		data[field.key] = field.type === "number" ? number(value, field.label) : value;
	}
	return data;
}
/** [label, text] of each filled field. */
function shown(kind, data, per) {
	return kind.fields.filter((field) => (!per || field.per === per) && (data?.[field.key] ?? "") !== "").map((field) => {
		const value = data[field.key];
		return [field.label, `${field.type === "date" ? nice(value) : field.type === "number" ? qty(value) : value} ${field.unit}`.trim()];
	});
}
/** The odometer or hour meter, if this kind has one. */
function readingOf(kind, data) {
	const field = kind.fields.find((row) => row.reading);
	const value = field && data?.[field.key];
	return {
		value: typeof value === "number" ? value : null,
		unit: field?.unit ?? ""
	};
}
// src/core/perms.ts
/** Every right a user group can hold: [part of the app, its name, can the part be switched off, rights]. */
var CATALOG = [
	[
		"service",
		"Service jobs",
		true,
		[
			["service.view", "Open service jobs that are assigned to them or that they created"],
			["service.lookup", "Find any device by its full number and see its service history, without the customer's details"],
			["service.all", "See everyone's jobs"],
			["service.create", "Create jobs"],
			["service.edit", "Edit and close their own jobs"],
			["service.edit_all", "Edit and close anyone's jobs"],
			["service.assign", "Assign jobs to other people"],
			["service.amounts", "See and edit estimates, prices and balances"],
			["service.old", "Edit jobs that closed more than 7 days ago"],
			["service.catalog", "Manage the services price list"],
			["service.delete", "Delete jobs"]
		]
	],
	[
		"clients",
		"Customer privacy",
		false,
		[
			["clients.names", "See customer names"],
			["clients.reveal", "Show a customer's phone and address one at a time. Every look is written in the activity log"],
			["clients.own", "See phone and address on open jobs that are assigned to them"],
			["clients.contact", "See every customer's phone, address and email"]
		]
	],
	[
		"reminders",
		"Service reminders",
		true,
		[["reminders.view", "See which customers are due and send them a reminder"], ["reminders.edit", "Add, move and close reminders"]]
	],
	[
		"contacts",
		"Contacts",
		true,
		[
			["contacts.view", "Open the contact directory"],
			["contacts.edit", "Add and edit contacts, log calls"],
			["contacts.merge", "Merge duplicate contacts"],
			["contacts.delete", "Delete contacts"]
		]
	],
	[
		"inventory",
		"Inventory",
		true,
		[
			["inventory.view", "See products and stock"],
			["inventory.edit", "Add products and change stock"],
			["inventory.import", "Import stock from Excel or CSV"],
			["inventory.categories", "Manage categories and low-stock limits"],
			["inventory.delete", "Delete products"]
		]
	],
	[
		"sales",
		"Sales",
		true,
		[
			["sales.view", "See sales history"],
			["sales.create", "Record sales"],
			["sales.undo", "Delete sales made in the last 24 hours"],
			["sales.delete", "Delete any sale"]
		]
	],
	[
		"challan",
		"Challans",
		true,
		[
			["challan.view", "See open challans"],
			["challan.edit", "Create challans and issue goods"],
			["challan.close", "Close, reopen and see closed challans"],
			["challan.delete", "Delete challans and older lines"]
		]
	],
	[
		"cashbook",
		"Cashbook",
		true,
		[
			["cashbook.view", "See the cashbook and balances"],
			["cashbook.create", "Record money in and out"],
			["cashbook.undo", "Delete entries from the last 3 days"],
			["cashbook.delete", "Delete any entry"]
		]
	],
	[
		"cheque",
		"Cheques",
		true,
		[
			["cheque.view", "See the cheque register"],
			["cheque.create", "Add cheques"],
			["cheque.confirm", "Mark cheques received or bounced"],
			["cheque.edit", "Edit and delete cheques"]
		]
	],
	[
		"attendance",
		"Attendance",
		true,
		[
			["attendance.own", "Check in and see their own attendance"],
			["attendance.manage", "See and correct everyone's attendance, with the place they checked in"],
			["attendance.pay", "See salaries, advances and payslips, and pay them"]
		]
	],
	[
		"reports",
		"Reports",
		false,
		[
			["reports.view", "See staff performance and workload"],
			["reports.export", "Download Excel files"],
			["reports.activity", "See the activity log"]
		]
	],
	[
		"admin",
		"Administration",
		false,
		[
			["admin.users", "Manage users"],
			["admin.groups", "Manage user groups"],
			["admin.settings", "Change company, service and attendance settings"],
			["admin.sharing", "Turn sharing on or off and sign out devices"]
		]
	]
];
var ALL = CATALOG.flatMap(([, , , items]) => items.map(([perm]) => perm));
var MODULES = Object.fromEntries(CATALOG.map(([key, name]) => [key, name]));
var SWITCHABLE = CATALOG.filter(([, , off]) => off).map(([key]) => key);
/** A right that makes no sense without others. */
var REQUIRES = {
	"service.lookup": ["service.view"],
	"clients.reveal": ["clients.names"],
	"clients.own": ["clients.names"],
	"clients.contact": ["clients.names"],
	"contacts.view": ["clients.names"],
	"contacts.edit": ["contacts.view"],
	"contacts.delete": ["contacts.view"],
	"contacts.merge": ["contacts.view", "clients.contact"],
	"reminders.view": ["clients.names"],
	"reminders.edit": ["reminders.view"],
	"attendance.pay": ["attendance.manage"],
	"service.all": ["service.view"],
	"service.create": ["service.view"],
	"service.edit": ["service.view"],
	"service.edit_all": ["service.all"],
	"service.assign": ["service.view"],
	"service.amounts": ["service.view"],
	"service.old": ["service.view"],
	"service.catalog": ["service.view"],
	"service.delete": ["service.view"],
	"inventory.edit": ["inventory.view"],
	"inventory.import": ["inventory.view"],
	"inventory.categories": ["inventory.view"],
	"inventory.delete": ["inventory.view"],
	"sales.create": ["sales.view"],
	"sales.undo": ["sales.view"],
	"sales.delete": ["sales.view"],
	"challan.edit": ["challan.view"],
	"challan.close": ["challan.view"],
	"challan.delete": ["challan.view"],
	"cashbook.create": ["cashbook.view"],
	"cashbook.undo": ["cashbook.view"],
	"cashbook.delete": ["cashbook.view"],
	"cheque.create": ["cheque.view"],
	"cheque.confirm": ["cheque.view"],
	"cheque.edit": ["cheque.view"]
};
/** Keeps known rights and adds the ones they depend on. */
function complete(perms) {
	const result = new Set([...perms].filter((perm) => ALL.includes(perm)));
	for (const perm of result) for (const parent of REQUIRES[perm] ?? []) result.add(parent);
	return result;
}
/** Takes rights away, together with everything that depends on them. */
function without(perms, denied) {
	const gone = new Set(denied);
	const result = new Set([...perms].filter((perm) => !gone.has(perm)));
	for (let before = -1; before !== result.size;) {
		before = result.size;
		for (const perm of [...result]) if ((REQUIRES[perm] ?? []).some((parent) => !result.has(parent))) result.delete(perm);
	}
	return result;
}
var STAFF = [
	"service.view",
	"service.lookup",
	"service.all",
	"service.create",
	"service.edit",
	"service.amounts",
	"clients.names",
	"clients.reveal",
	"reminders.view",
	"reminders.edit",
	"contacts.view",
	"contacts.edit",
	"inventory.view",
	"inventory.edit",
	"sales.view",
	"sales.create",
	"sales.undo",
	"challan.view",
	"challan.edit",
	"cashbook.view",
	"cashbook.create",
	"cashbook.undo",
	"cheque.view",
	"cheque.create",
	"cheque.confirm",
	"attendance.own"
];
/** [key, name, description, rights]. Administrators may do everything, always. */
var DEFAULT_GROUPS = [
	[
		"admins",
		"Administrators",
		"Full access to everything, including backups. Cannot be changed.",
		ALL
	],
	[
		"managers",
		"Managers",
		"Run the business day to day, without system settings.",
		ALL.filter((perm) => !perm.startsWith("admin."))
	],
	[
		"staff",
		"Staff",
		"Counter work: jobs, stock, sales, challans and cash.",
		STAFF
	],
	[
		"technicians",
		"Technicians",
		"Work on their own jobs, look up any device by its number, and see stock.",
		[
			"attendance.own",
			"clients.names",
			"clients.own",
			"inventory.view",
			"service.create",
			"service.edit",
			"service.lookup",
			"service.view"
		]
	]
];
/** Rights that came with version 3, for groups from before it. */
var SINCE_3 = ALL.filter((perm) => /^(clients|reminders)\./.test(perm) || perm === "service.lookup" || perm === "attendance.pay");
// src/core/places.ts
var PLACE_TYPES = {
	garage: "Garage",
	shop: "Shop",
	office: "Office",
	workshop: "Workshop",
	store: "Store"
};
var spotOf = (row) => ({
	id: row.id,
	name: row.name,
	type: row.type in PLACE_TYPES ? row.type : "shop",
	phone: row.phone ?? "",
	address: row.address ?? "",
	kinds: json(row.kinds, []),
	active: Boolean(row.active)
});
/** Records from before there were locations, or of one that is gone, belong to the main one. */
var placeOf$1 = (c, id) => c.places.some((one) => one.id === id) ? id : c.main;
var placeSql = (c, column) => `(CASE WHEN ${column} IN (${c.places.map((one) => one.id).join()}) THEN ${column} ELSE ${c.main} END)`;
/** Several, so that it has to be said which one. */
var placeName = (c, id) => c.places.length > 1 ? c.places.find((one) => one.id === placeOf$1(c, id)).name : "";
var nameSql = (c, column) => c.places.length > 1 ? `CASE ${placeSql(c, column)} ${c.places.map((one) => `WHEN ${one.id} THEN '${one.name.replaceAll("'", "''")}'`).join(" ")} END` : "''";
var mayAt = (c, id) => !c.mine || !c.places.length || c.mine.includes(placeOf$1(c, id));
/** SQL that leaves only what belongs to the locations of this person. */
var within$1 = (c, column) => !c.mine || !c.places.length ? "1=1" : c.mine.length ? `${placeSql(c, column)} IN (${c.mine.join()})` : "0=1";
/** Of that, only the location that the screen shows. */
var chosen = (c, column) => c.at ? `${placeSql(c, column)}=${c.at}` : "1=1";
var shownAt = (c, column) => `${within$1(c, column)} AND ${chosen(c, column)}`;
/** Counts by location: the location of a row in SQL. */
var placeKey = (c, column) => c.places.length ? placeSql(c, column) : "0";
/** Where this person can put something new. */
var openPlaces = (c) => c.places.filter((one) => one.active && mayAt(c, one.id));
/** The location of a record that is being saved. `old` is where it was, if it is there already. */
function choosePlace(c, value, old) {
	if (!c.places.length) return old ?? null;
	const [typed, open] = [Number(value) || 0, openPlaces(c)];
	if (typed) {
		if (!(old !== void 0 && typed === placeOf$1(c, old)) && !open.some((one) => one.id === typed)) throw new UserError("Choose one of your locations.");
		return typed;
	}
	if (old !== void 0) return old;
	return (open.find((one) => one.id === c.at) ?? open.find((one) => one.id === c.main) ?? open[0])?.id ?? c.main;
}
// src/core/states.ts
/** Pending: still to do. Repaired: done, and here for the customer to collect. Closed: the customer has it back. */
var STATUSES = [
	"Pending",
	"Repaired",
	"Closed"
];
/** Closed without a repair. It is no choice of its own, but an answer when a job is closed, and it keeps the job out of the bill, the stock and the reminders. */
var UNDONE = "Cancelled";
/** The work is done: parts have left the stock, and the next service is planned. */
var DONE = ["Repaired", "Closed"];
/** The item is no longer here. */
var CLOSED = ["Closed", UNDONE];
var inside = (states) => `(${states.map((one) => `'${one}'`).join()})`;
var [DONE_SQL, CLOSED_SQL] = [inside(DONE), inside(CLOSED)];
var ITEM_STATES = [
	"In Progress",
	"Completed",
	"Cancelled"
];
/** What people read. */
var say = (state) => ({
	"In Progress": "Pending",
	Completed: "Repaired",
	Cancelled: "Not repaired"
})[String(state)] ?? String(state ?? "");
/** Earlier versions had ten words for it. Data from them, or from a device that was not updated yet, is put right. */
async function fewerStates(db) {
	const known = inside([...STATUSES, UNDONE]);
	if (!await db.one(`SELECT 1 FROM service_jobs WHERE COALESCE(status,'') NOT IN ${known} LIMIT 1`)) return;
	await db.run("UPDATE service_jobs SET status='Closed', closed_at=COALESCE(NULLIF(closed_at,''),NULLIF(actual_completion,''),received_date,'') WHERE status IN ('Delivered','Completed','Resolved')");
	await db.run("UPDATE service_jobs SET status='Repaired', actual_completion=COALESCE(NULLIF(actual_completion,''),substr(updated_at,1,16),received_date) WHERE status='Ready'");
	await db.run(`UPDATE service_jobs SET status='Pending', actual_completion='' WHERE COALESCE(status,'') NOT IN ${known}`);
}
// src/core/schema.ts
var TABLES$1 = [
	`CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, is_admin INTEGER DEFAULT 0,
    salary REAL DEFAULT 0, custom_start TEXT, custom_end TEXT, custom_grace INTEGER, created_at TEXT, half_day_percent REAL DEFAULT 50, shift2_start TEXT, shift2_end TEXT,
    shift2_pay_rate REAL DEFAULT 1.0, shift2_grace INTEGER, active_shift INTEGER DEFAULT 1, full_name TEXT DEFAULT '', phone TEXT DEFAULT '', active INTEGER DEFAULT 1,
    must_change INTEGER DEFAULT 0, theme TEXT DEFAULT 'auto', accent TEXT DEFAULT '', pay_type TEXT DEFAULT 'monthly', overtime_rate REAL DEFAULT 0,
    field_staff INTEGER DEFAULT 0, all_places INTEGER DEFAULT 1)`,
	`CREATE TABLE IF NOT EXISTS user_groups_def (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT UNIQUE, name TEXT NOT NULL UNIQUE COLLATE NOCASE, description TEXT DEFAULT '')`,
	`CREATE TABLE IF NOT EXISTS group_permissions (group_id INTEGER NOT NULL REFERENCES user_groups_def(id) ON DELETE CASCADE, perm TEXT NOT NULL, PRIMARY KEY (group_id, perm))`,
	`CREATE TABLE IF NOT EXISTS group_members (group_id INTEGER NOT NULL REFERENCES user_groups_def(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, PRIMARY KEY (group_id, user_id))`,
	`CREATE TABLE IF NOT EXISTS user_permissions (user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, perm TEXT NOT NULL, allow INTEGER NOT NULL, PRIMARY KEY (user_id, perm))`,
	`CREATE TABLE IF NOT EXISTS signins (token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, device TEXT DEFAULT '', ip TEXT DEFAULT '',
    created_at TEXT, last_seen TEXT)`,
	`CREATE TABLE IF NOT EXISTS invites (token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY AUTOINCREMENT, category TEXT NOT NULL, sub_category TEXT DEFAULT '', item_name TEXT NOT NULL,
    quantity INTEGER DEFAULT 0, godown_qty INTEGER DEFAULT 0, office_qty INTEGER DEFAULT 0, low_stock_threshold INTEGER DEFAULT 5, created_at TEXT, updated_at TEXT,
    version INTEGER DEFAULT 1)`,
	`CREATE TABLE IF NOT EXISTS category_thresholds (category TEXT PRIMARY KEY, threshold INTEGER DEFAULT 5)`,
	`CREATE TABLE IF NOT EXISTS inventory_import_log (id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT NOT NULL, category TEXT NOT NULL, sub_category TEXT DEFAULT '',
    item_name TEXT NOT NULL, location TEXT DEFAULT '', qty_before INTEGER DEFAULT 0, qty_after INTEGER NOT NULL, imported_by TEXT NOT NULL, created_at TEXT)`,
	`CREATE TABLE IF NOT EXISTS sales (id INTEGER PRIMARY KEY AUTOINCREMENT, sale_date TEXT, notes TEXT DEFAULT '', created_by TEXT NOT NULL, total_items INTEGER DEFAULT 0,
    customer_name TEXT DEFAULT '', amount REAL DEFAULT 0, place_id INTEGER)`,
	`CREATE TABLE IF NOT EXISTS sale_items (id INTEGER PRIMARY KEY AUTOINCREMENT, sale_id INTEGER NOT NULL REFERENCES sales(id), product_id INTEGER, item_name TEXT NOT NULL,
    category TEXT NOT NULL, quantity INTEGER NOT NULL, stock_source TEXT DEFAULT 'godown')`,
	`CREATE TABLE IF NOT EXISTS customers (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, phone TEXT, email TEXT, address TEXT, created_at TEXT,
    notes TEXT DEFAULT '', version INTEGER DEFAULT 1)`,
	`CREATE TABLE IF NOT EXISTS customer_call_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, customer_id INTEGER NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    call_date TEXT, call_type TEXT DEFAULT 'Phone Call', notes TEXT NOT NULL, logged_by TEXT DEFAULT '', created_at TEXT)`,
	`CREATE TABLE IF NOT EXISTS asset_kinds (key TEXT PRIMARY KEY, name TEXT NOT NULL, plural TEXT DEFAULT '', brand_label TEXT DEFAULT 'Brand',
    model_label TEXT DEFAULT 'Model', serial_label TEXT DEFAULT 'Serial number', fields TEXT DEFAULT '[]', checklist TEXT DEFAULT '[]', remind_months INTEGER DEFAULT 0,
    remind_reading INTEGER DEFAULT 0, sort INTEGER DEFAULT 100, active INTEGER DEFAULT 1)`,
	`CREATE TABLE IF NOT EXISTS assets (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT DEFAULT '', customer_id INTEGER REFERENCES customers(id), brand TEXT DEFAULT '',
    model TEXT DEFAULT '', serial TEXT DEFAULT '', serial_key TEXT UNIQUE, data TEXT DEFAULT '{}', notes TEXT DEFAULT '', created_at TEXT)`,
	`CREATE TABLE IF NOT EXISTS service_jobs (id INTEGER PRIMARY KEY AUTOINCREMENT, job_number TEXT UNIQUE, customer_id INTEGER REFERENCES customers(id), printer_brand TEXT,
    printer_model TEXT, serial_number TEXT, problem_description TEXT, status TEXT DEFAULT 'New', priority TEXT DEFAULT 'Normal', received_date TEXT,
    estimated_completion TEXT, actual_completion TEXT, technician TEXT, notes TEXT, pinned INTEGER DEFAULT 0, pinned_by TEXT DEFAULT '', gst_percent REAL DEFAULT 0,
    created_at TEXT, updated_at TEXT, received_time TEXT DEFAULT '', title TEXT DEFAULT '', discount REAL DEFAULT 0, mode TEXT DEFAULT '', site TEXT DEFAULT '',
    visit_date TEXT DEFAULT '', visit_time TEXT DEFAULT '', duration INTEGER DEFAULT 60, outcome TEXT DEFAULT '', created_by TEXT DEFAULT '', version INTEGER DEFAULT 1,
    next_service TEXT DEFAULT '', next_title TEXT DEFAULT '', next_repeat INTEGER DEFAULT 0, closed_at TEXT DEFAULT '',
    place_id INTEGER)`,
	`CREATE TABLE IF NOT EXISTS job_printers (id INTEGER PRIMARY KEY AUTOINCREMENT, job_id INTEGER NOT NULL REFERENCES service_jobs(id), printer_brand TEXT DEFAULT '',
    printer_model TEXT DEFAULT '', serial_number TEXT DEFAULT '', sort_order INTEGER DEFAULT 0, printer_status TEXT DEFAULT 'In Progress', printer_eta TEXT DEFAULT '',
    asset_id INTEGER, kind TEXT DEFAULT '', data TEXT DEFAULT '', checks TEXT DEFAULT '')`,
	`CREATE TABLE IF NOT EXISTS estimates (id INTEGER PRIMARY KEY AUTOINCREMENT, job_id INTEGER REFERENCES service_jobs(id), item_description TEXT, quantity REAL DEFAULT 1,
    unit_price REAL DEFAULT 0, printer_index INTEGER DEFAULT -1, sort_order INTEGER DEFAULT 0, product_id INTEGER, stock_source TEXT DEFAULT '', taken INTEGER DEFAULT 0,
    part INTEGER DEFAULT 0)`,
	`CREATE TABLE IF NOT EXISTS part_orders (id INTEGER PRIMARY KEY AUTOINCREMENT, job_id INTEGER REFERENCES service_jobs(id) ON DELETE CASCADE, product_id INTEGER,
    name TEXT NOT NULL, quantity REAL DEFAULT 1, status TEXT DEFAULT 'wanted', supplier TEXT DEFAULT '', note TEXT DEFAULT '', expected TEXT DEFAULT '',
    stock_source TEXT DEFAULT '', taken INTEGER DEFAULT 0, created_by TEXT DEFAULT '', created_at TEXT, ordered_by TEXT DEFAULT '', ordered_at TEXT DEFAULT '',
    arrived_at TEXT DEFAULT '', place_id INTEGER)`,
	`CREATE TABLE IF NOT EXISTS services (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE COLLATE NOCASE, category TEXT DEFAULT '', rate REAL DEFAULT 0,
    notes TEXT DEFAULT '', kind TEXT DEFAULT '', remind_months INTEGER DEFAULT 0)`,
	`CREATE TABLE IF NOT EXISTS reminders (id INTEGER PRIMARY KEY AUTOINCREMENT, customer_id INTEGER NOT NULL REFERENCES customers(id) ON DELETE CASCADE, asset_id INTEGER,
    job_id INTEGER, title TEXT NOT NULL, field TEXT DEFAULT '', due_date TEXT NOT NULL, due_reading REAL, repeat_months INTEGER DEFAULT 0, status TEXT DEFAULT 'open',
    notes TEXT DEFAULT '', sent_count INTEGER DEFAULT 0, last_sent TEXT DEFAULT '', last_channel TEXT DEFAULT '', created_by TEXT DEFAULT '', created_at TEXT,
    closed_at TEXT DEFAULT '', result_job_id INTEGER, repeat_days INTEGER DEFAULT 0)`,
	`CREATE TABLE IF NOT EXISTS challans (id INTEGER PRIMARY KEY AUTOINCREMENT, challan_number TEXT UNIQUE, customer_name TEXT NOT NULL, created_by TEXT NOT NULL,
    created_at TEXT, closed INTEGER DEFAULT 0, closed_by TEXT DEFAULT '', closed_at TEXT DEFAULT '', place_id INTEGER)`,
	`CREATE TABLE IF NOT EXISTS challan_items (id INTEGER PRIMARY KEY AUTOINCREMENT, challan_id INTEGER NOT NULL REFERENCES challans(id), item_name TEXT NOT NULL,
    category TEXT DEFAULT '', sub_category TEXT DEFAULT '', quantity INTEGER NOT NULL DEFAULT 1, product_id INTEGER, is_custom INTEGER DEFAULT 0, item_date TEXT,
    item_time TEXT DEFAULT '', added_by TEXT NOT NULL, stock_source TEXT DEFAULT 'godown')`,
	`CREATE TABLE IF NOT EXISTS cashbook (id INTEGER PRIMARY KEY AUTOINCREMENT, entry_date TEXT NOT NULL, description TEXT NOT NULL, amount REAL NOT NULL,
    direction TEXT NOT NULL DEFAULT 'in', source TEXT DEFAULT 'other', source_ref TEXT DEFAULT '', product_id INTEGER, qty_used INTEGER DEFAULT 0,
    created_by TEXT NOT NULL, created_at TEXT, stock_source TEXT DEFAULT 'godown', credit_party TEXT DEFAULT '', place_id INTEGER)`,
	`CREATE TABLE IF NOT EXISTS cashbook_inventory_items (id INTEGER PRIMARY KEY AUTOINCREMENT, cashbook_id INTEGER NOT NULL REFERENCES cashbook(id) ON DELETE CASCADE,
    product_id INTEGER NOT NULL, qty_used INTEGER NOT NULL, stock_source TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS cheques (id INTEGER PRIMARY KEY AUTOINCREMENT, cheque_date TEXT NOT NULL, cheque_number TEXT NOT NULL, payor_name TEXT NOT NULL,
    amount REAL NOT NULL, entry_date TEXT NOT NULL, entry_time TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', confirmed_by TEXT, confirmed_at TEXT,
    created_by TEXT NOT NULL, created_at TEXT, place_id INTEGER)`,
	`CREATE TABLE IF NOT EXISTS attendance (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id), username TEXT NOT NULL,
    work_date TEXT NOT NULL, check_in_time TEXT, check_out_time TEXT, check_in_lat REAL, check_in_lon REAL, status TEXT DEFAULT 'present', is_half_day INTEGER DEFAULT 0,
    delay_minutes INTEGER DEFAULT 0, work_duration_minutes INTEGER DEFAULT 0, admin_note TEXT DEFAULT '', shift_no INTEGER DEFAULT 1, in_acc INTEGER, in_dist INTEGER,
    in_place TEXT DEFAULT '', out_lat REAL, out_lon REAL, out_acc INTEGER, out_dist INTEGER, out_place TEXT DEFAULT '', clock_off INTEGER DEFAULT 0, UNIQUE(user_id,
    work_date))`,
	`CREATE TABLE IF NOT EXISTS places (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, lat REAL NOT NULL, lon REAL NOT NULL, radius INTEGER DEFAULT 200, active INTEGER DEFAULT 1,
    jobs INTEGER DEFAULT 0, type TEXT DEFAULT '', phone TEXT DEFAULT '', address TEXT DEFAULT '', kinds TEXT DEFAULT '')`,
	`CREATE TABLE IF NOT EXISTS user_places (user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, place_id INTEGER NOT NULL REFERENCES places(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, place_id))`,
	`CREATE TABLE IF NOT EXISTS holidays (day TEXT PRIMARY KEY, name TEXT DEFAULT '')`,
	`CREATE TABLE IF NOT EXISTS pay_entries (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id), day TEXT NOT NULL, kind TEXT NOT NULL,
    amount REAL NOT NULL, note TEXT DEFAULT '', cash_id INTEGER, created_by TEXT DEFAULT '', created_at TEXT)`,
	`CREATE TABLE IF NOT EXISTS payslips (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id), month TEXT NOT NULL, data TEXT NOT NULL,
    net REAL DEFAULT 0, paid_on TEXT DEFAULT '', paid_by TEXT DEFAULT '', cash_id INTEGER, created_by TEXT DEFAULT '', created_at TEXT, UNIQUE(user_id, month))`,
	`CREATE TABLE IF NOT EXISTS activity_log (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, is_admin INTEGER DEFAULT 0, action TEXT NOT NULL,
    module TEXT NOT NULL, detail TEXT DEFAULT '', ip_address TEXT DEFAULT '', created_at TEXT)`,
	`CREATE TABLE IF NOT EXISTS backup_log (id INTEGER PRIMARY KEY AUTOINCREMENT, backup_type TEXT NOT NULL, modules TEXT NOT NULL, date_range TEXT DEFAULT '',
    destination TEXT DEFAULT 'local', email_sent_to TEXT DEFAULT '', filename TEXT DEFAULT '', status TEXT DEFAULT 'ok', error TEXT DEFAULT '',
    triggered_by TEXT DEFAULT '', created_at TEXT)`
];
/** They describe this device only, and are never sent or kept in backups. */
var OWN$1 = [
	`CREATE TABLE IF NOT EXISTS sync_state (key TEXT PRIMARY KEY, value TEXT)`,
	`CREATE TABLE IF NOT EXISTS sync_ids (tbl TEXT PRIMARY KEY, last INTEGER NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS sync_dirty (tbl TEXT NOT NULL, pk TEXT NOT NULL, PRIMARY KEY (tbl, pk))`,
	`CREATE TABLE IF NOT EXISTS sync_ops (n INTEGER PRIMARY KEY AUTOINCREMENT, tbl TEXT NOT NULL, key TEXT NOT NULL, op TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS sync_base (tbl TEXT NOT NULL, key TEXT NOT NULL, gone INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY (tbl, key))`,
	`CREATE INDEX IF NOT EXISTS ix_sync_ops ON sync_ops(tbl, key)`,
	`CREATE TABLE IF NOT EXISTS device (key TEXT PRIMARY KEY, value TEXT)`
];
var INDEXES = [
	`CREATE INDEX IF NOT EXISTS ix_jobs_customer ON service_jobs(customer_id)`,
	`CREATE INDEX IF NOT EXISTS ix_jobs_status ON service_jobs(status, received_date)`,
	`CREATE INDEX IF NOT EXISTS ix_jobs_tech ON service_jobs(technician)`,
	`CREATE INDEX IF NOT EXISTS ix_printers_job ON job_printers(job_id)`,
	`CREATE INDEX IF NOT EXISTS ix_estimates_job ON estimates(job_id)`,
	`CREATE INDEX IF NOT EXISTS ix_part_orders_job ON part_orders(job_id)`,
	`CREATE INDEX IF NOT EXISTS ix_part_orders_status ON part_orders(status)`,
	`CREATE INDEX IF NOT EXISTS ix_calls_customer ON customer_call_logs(customer_id)`,
	`CREATE INDEX IF NOT EXISTS ix_cash_date ON cashbook(entry_date)`,
	`CREATE INDEX IF NOT EXISTS ix_cash_ref ON cashbook(source_ref)`,
	`CREATE INDEX IF NOT EXISTS ix_cash_items ON cashbook_inventory_items(cashbook_id)`,
	`CREATE INDEX IF NOT EXISTS ix_sale_items ON sale_items(sale_id)`,
	`CREATE INDEX IF NOT EXISTS ix_challan_items ON challan_items(challan_id)`,
	`CREATE INDEX IF NOT EXISTS ix_products_cat ON products(category)`,
	`CREATE INDEX IF NOT EXISTS ix_printers_asset ON job_printers(asset_id)`,
	`CREATE INDEX IF NOT EXISTS ix_assets_customer ON assets(customer_id)`,
	`CREATE INDEX IF NOT EXISTS ix_reminders_due ON reminders(status, due_date)`,
	`CREATE INDEX IF NOT EXISTS ix_reminders_asset ON reminders(asset_id)`,
	`CREATE INDEX IF NOT EXISTS ix_attendance_day ON attendance(work_date)`
];
var SCHEMA_STEPS = [
	...TABLES$1,
	...OWN$1,
	...INDEXES
].map((sql) => ({ sql }));
/** What a setting is until someone changes it. */
var DEFAULTS = {
	company: "My Company",
	company_phone: "",
	company_email: "",
	company_address: "",
	gstin: "",
	currency: "INR",
	tax_name: "GST",
	default_tax: "0",
	timezone: "Asia/Kolkata",
	country_code: "91",
	main_place: "",
	asset_label: "Printer",
	job_prefix: "SVC",
	lead_days: "2",
	job_footer: "",
	company_logo: "",
	modules_off: "",
	sharing: "0",
	tunnel: "",
	office_start: "09:30",
	office_end: "18:30",
	grace: "15",
	half_day_after: "120",
	weekly_off: "6",
	checkin_rule: "gps",
	gps_accuracy: "200",
	office_lat: "",
	office_lon: "",
	office_radius: "200",
	late_cut: "half",
	overtime_after: "30",
	leave_days: "0",
	remind_ahead: "7",
	remind_email: "0",
	remind_email_last: "",
	reveal_limit: "50",
	review_link: "",
	msg_reminder: "Hello {name}, your {item} is due for {title} on {date}. Reply here or call {phone} to book a time.\n{company}",
	msg_received: "Hello {name}, we have received your {item}. Your job number is {job}. Expected by {date}.\n{company} {phone}",
	msg_status: "*{company}*\nService job *{job}*\nWork: {item}\nStatus: *{status}*\n{expected}\n{questions}",
	msg_ready: "Hello {name}, your {item} is ready. Job {job}. {balance}\n{company} {phone}",
	msg_done: "Hello {name}, thank you for choosing {company}. Job {job} is complete. {review}",
	default_low_stock: "5",
	ocr_key: "",
	auto_backup: "1",
	backup_keep: "14",
	smtp_host: "smtp.gmail.com",
	smtp_port: "587",
	smtp_user: "",
	smtp_pass: "",
	smtp_to: "",
	email_backup: "off",
	email_last: ""
};
/** Columns that came after the tables, for databases from before them: [table, column, what it holds]. */
var LATER = [
	[
		"service_jobs",
		"next_title",
		"TEXT DEFAULT ''"
	],
	[
		"service_jobs",
		"next_repeat",
		"INTEGER DEFAULT 0"
	],
	[
		"service_jobs",
		"closed_at",
		"TEXT DEFAULT ''"
	],
	[
		"reminders",
		"repeat_days",
		"INTEGER DEFAULT 0"
	],
	[
		"estimates",
		"part",
		"INTEGER DEFAULT 0"
	],
	...[
		"service_jobs",
		"part_orders",
		"sales",
		"challans",
		"cashbook",
		"cheques"
	].map((table) => [
		table,
		"place_id",
		"INTEGER"
	]),
	[
		"users",
		"all_places",
		"INTEGER DEFAULT 1"
	],
	[
		"places",
		"jobs",
		"INTEGER DEFAULT 0"
	],
	...[
		"type",
		"phone",
		"address",
		"kinds"
	].map((column) => [
		"places",
		column,
		"TEXT DEFAULT ''"
	])
];
/** Brings the database, new or from an earlier version, up to the present layout. */
async function migrate(db) {
	if (await db.value("PRAGMA user_version") >= 6) return;
	await db.tx(async () => {
		for (const [table, column, what] of LATER) if (!(await db.all(`PRAGMA table_info(${table})`)).some((row) => row.name === column)) await db.run(`ALTER TABLE ${table} ADD COLUMN ${column} ${what}`);
		for (const [key, name, description, perms] of DEFAULT_GROUPS) {
			if (key !== "admins" && await db.one("SELECT 1 FROM settings WHERE key='groups_ready'")) continue;
			await db.run("INSERT OR IGNORE INTO user_groups_def(key,name,description) VALUES(?,?,?)", [
				key,
				name,
				description
			]);
			const id = await db.value("SELECT id FROM user_groups_def WHERE key=?", [key]);
			if (key !== "admins") for (const perm of complete(perms)) await db.later("INSERT OR IGNORE INTO group_permissions VALUES(?,?)", [id, perm]);
		}
		await db.run("INSERT OR IGNORE INTO settings VALUES('groups_ready','1')");
		await seed(db);
		await fewerStates(db);
		await db.run("INSERT OR IGNORE INTO settings VALUES('shop_layout','3')");
		await db.run(`PRAGMA user_version=6`);
	});
}
// src/core/ctx.ts
var encoder$5 = new TextEncoder();
var Ctx = class Ctx {
	db;
	user = {
		id: 0,
		username: "system",
		full_name: ""
	};
	perms = /* @__PURE__ */ new Set();
	admin = false;
	via = "here";
	/** The locations this person works at. Null: all of them. */
	mine = null;
	/** The one location that the screen shows, or 0 for all of them together. */
	at = 0;
	/** What the signed-in device is called, and where it is. */
	device = "";
	ip = "";
	/** The mark of this sign-in, and the customers whose number it was shown, with the time. */
	signin = "";
	shown = /* @__PURE__ */ new Map();
	shop;
	secret = "";
	constructor(db, shop) {
		this.db = db;
		this.shop = shop;
	}
	static async open(db) {
		return new Ctx(db, db.shop ?? await Ctx.load(db));
	}
	static async load(db) {
		const saved = Object.fromEntries((await db.all("SELECT key,value FROM settings")).map((row) => [row.key, row.value]));
		const shop = {
			cfg: {
				...DEFAULTS,
				...saved
			},
			kinds: (await db.all("SELECT * FROM asset_kinds ORDER BY sort,name")).map(unpack$1),
			places: (await db.all("SELECT * FROM places WHERE jobs=1 ORDER BY id")).map(spotOf)
		};
		const main = Number(shop.cfg.main_place);
		shop.places.sort((x, y) => Number(y.id === main) - Number(x.id === main) || Number(y.active) - Number(x.active) || x.name.localeCompare(y.name));
		db.shop = shop;
		return shop;
	}
	async reload() {
		this.shop = await Ctx.load(this.db);
	}
	get cfg() {
		return this.shop.cfg;
	}
	get kinds() {
		return this.shop.kinds;
	}
	/** Where jobs are taken in, the main location first, also those that were switched off. */
	get places() {
		return this.shop.places;
	}
	get main() {
		const [first] = this.places;
		return !first || String(first.id) === this.cfg.main_place ? first?.id ?? 0 : Math.min(...this.places.map((one) => one.id));
	}
	async be(user) {
		this.user = user;
		this.mine = null;
		if (await this.db.one("SELECT 1 FROM group_members m JOIN user_groups_def d ON d.id=m.group_id WHERE m.user_id=? AND d.key='admins'", [user.id])) {
			this.admin = true;
			this.perms = new Set(ALL);
			return;
		}
		this.admin = false;
		if (!(user.all_places ?? await this.db.value("SELECT all_places FROM users WHERE id=?", [user.id]) ?? 1)) this.mine = (await this.db.all("SELECT place_id FROM user_places WHERE user_id=?", [user.id])).map((row) => row.place_id);
		const held = await this.db.all("SELECT p.perm FROM group_members m JOIN group_permissions p ON p.group_id=m.group_id WHERE m.user_id=?", [user.id]);
		const own = await this.db.all("SELECT perm,allow FROM user_permissions WHERE user_id=?", [user.id]);
		const pick = (allow) => own.filter((row) => Boolean(row.allow) === allow).map((row) => row.perm);
		this.perms = without(complete([...held.map((row) => row.perm), ...pick(true)]), pick(false));
	}
	/** For what the app does by itself. */
	everything() {
		this.mine = null;
		this.admin = true;
		this.perms = new Set(ALL);
	}
	get off() {
		return this.cfg.modules_off.split(",").filter(Boolean);
	}
	can(perm) {
		return this.perms.has(perm) && !this.off.includes(perm.split(".")[0]);
	}
	need(...perms) {
		if (!perms.some((perm) => this.can(perm))) throw denied();
	}
	now() {
		return moment(this.cfg.timezone);
	}
	today() {
		return this.now().slice(0, 10);
	}
	money(amount) {
		return money(amount, this.cfg.currency);
	}
	addWorkingDays(from, days) {
		const off = Number(this.cfg.weekly_off || 6);
		let day = from;
		for (let left = days, guard = 0; left > 0 && guard < 3e3; guard++) {
			day = addDays(day, 1);
			if (((/* @__PURE__ */ new Date(`${day}T00:00:00Z`)).getUTCDay() + 6) % 7 !== off) left--;
		}
		return day;
	}
	async log(action, module, detail = "") {
		await this.db.add("activity_log", {
			username: this.user.username,
			is_admin: this.admin,
			action,
			module,
			detail: String(detail ?? "").slice(0, 500),
			ip_address: this.ip,
			created_at: this.now()
		});
	}
	async save(values) {
		await this.db.tx(async () => {
			for (const [key, value] of Object.entries(values)) await this.db.run("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [key, String(value)]);
		});
		await this.reload();
	}
	/** Next free number for today. Call it inside tx(), so that two people cannot get the same one. A second synced device adds its own mark, because it cannot see what the first one uses while offline. */
	async nextNumber(table, column, prefix) {
		const block = Number(await this.db.value("SELECT value FROM sync_state WHERE key='block'") ?? 0);
		const start = `${prefix}${block ? `-P${block + 1}` : ""}-`;
		const used = await this.db.all(`SELECT ${column} AS n FROM ${table} WHERE substr(${column},1,?)=?`, [start.length, start]);
		const last = Math.max(0, ...used.map((row) => row.n.slice(start.length)).filter((tail) => /^\d+$/.test(tail)).map(Number));
		return `${start}${String(last + 1).padStart(3, "0")}`;
	}
	async key() {
		this.secret ||= await this.db.value("SELECT value FROM device WHERE key='secret'") ?? "";
		if (!this.secret) {
			this.secret = base64url(crypto.getRandomValues(/* @__PURE__ */ new Uint8Array(32)));
			await this.db.run("INSERT INTO device VALUES('secret',?)", [this.secret]);
		}
		return this.secret;
	}
	async seal(id) {
		return base64url(hmac$1(sha256, encoder$5.encode(await this.key()), encoder$5.encode(`customer ${this.user.id} ${id}`)).slice(0, 15));
	}
	/** A page that hides the customer still has to say which customer a new job is for. The mark stops people from trying out numbers. */
	async ref(id) {
		return !id || this.can("clients.contact") ? String(id ?? "") : `${id}.${await this.seal(id)}`;
	}
	/** The customer id behind such a mark. known: an id that this person already works with. */
	async readRef(value, known) {
		const found = /^(\d+)(?:\.([\w-]+))?$/.exec(String(value ?? "").trim());
		if (!found) return null;
		const id = Number(found[1]);
		if (!found[2]) return this.can("clients.contact") || id === known ? id : null;
		return found[2] === await this.seal(id) ? id : null;
	}
	fail(message) {
		throw new UserError(message);
	}
};
// src/core/db.ts
/** Each device that shares a database numbers its records in its own range, so two devices never hand out the same id. */
var BLOCK = 1e9;
/** 12 on the first device, 12-P2 on the second. */
var shortId = (id) => {
	const block = Math.floor(id / BLOCK);
	return block ? `${id % BLOCK}-P${block + 1}` : String(id);
};
var clean = (value) => value === void 0 || value === null ? null : typeof value === "boolean" ? Number(value) : typeof value === "number" ? Number.isFinite(value) ? value : null : String(value);
var Db = class Db {
	native;
	waiting = [];
	inside = false;
	line = Promise.resolve();
	listeners = /* @__PURE__ */ new Set();
	/** Goes up with every change that others can see. */
	version = 1;
	/** Settings and kinds of items, kept until one of them changes. */
	shop = null;
	constructor(native) {
		this.native = native;
	}
	static async open(native) {
		const db = new Db(native);
		await native.run([{ sql: "ROLLBACK" }]).catch(() => void 0);
		await native.run([{ sql: "PRAGMA foreign_keys=ON" }]);
		await db.hold(async () => {
			await native.run(SCHEMA_STEPS);
			await migrate(db);
		});
		return db;
	}
	/** One at a time. Whoever reads or writes does it inside, so that nobody sees half of someone else's work. */
	hold(work) {
		const mine = this.line.then(work);
		this.line = mine.catch(() => void 0);
		return mine;
	}
	/** All-or-nothing write. Any error undoes everything done inside. */
	async tx(work) {
		if (this.inside) return work();
		await this.native.run([{ sql: "BEGIN IMMEDIATE" }]);
		this.inside = true;
		try {
			const result = await work();
			await this.flush();
			await this.native.run([{ sql: "COMMIT" }]);
			return result;
		} catch (error) {
			this.waiting = [];
			this.shop = null;
			await this.native.run([{ sql: "ROLLBACK" }]).catch(() => void 0);
			throw error;
		} finally {
			this.inside = false;
		}
	}
	send(sql, params) {
		const steps = [...this.waiting, {
			sql,
			params: params.map(clean)
		}];
		this.waiting = [];
		return this.native.run(steps);
	}
	async flush() {
		if (this.waiting.length) {
			const steps = this.waiting;
			this.waiting = [];
			await this.native.run(steps);
		}
	}
	run(sql, params = []) {
		return this.send(sql, params);
	}
	async all(sql, params = []) {
		return (await this.send(sql, params)).rows;
	}
	async one(sql, params = []) {
		return (await this.send(sql, params)).rows[0] ?? null;
	}
	/** The first column of the first row. */
	async value(sql, params = []) {
		const row = await this.one(sql, params);
		return row ? Object.values(row)[0] ?? null : null;
	}
	/** A write whose result nobody needs. It travels together with the next one, which is much faster on a phone. Only inside tx(). */
	async later(sql, params = []) {
		if (!this.inside) {
			await this.send(sql, params);
			return;
		}
		this.waiting.push({
			sql,
			params: params.map(clean)
		});
		if (this.waiting.length >= 400) await this.flush();
	}
	/** Inserts one record and returns its id. Every new record with an id must be made here (see BLOCK). */
	async add(table, values) {
		const block = await this.one("SELECT (SELECT value FROM sync_state WHERE key='block') AS block, (SELECT last FROM sync_ids WHERE tbl=?) AS last", [table]);
		if (block?.block !== null && block?.block !== void 0) {
			const id = Math.max(block.last ?? 0, Number(block.block) * BLOCK) + 1;
			values = {
				...values,
				id
			};
			await this.run("INSERT INTO sync_ids VALUES(?,?) ON CONFLICT(tbl) DO UPDATE SET last=excluded.last", [table, id]);
		}
		return (await this.run(`INSERT INTO ${table}(${Object.keys(values).join()}) VALUES(${Object.keys(values).map(() => "?").join()})`, Object.values(values))).id;
	}
	async set(table, values, where, params = []) {
		return (await this.run(`UPDATE ${table} SET ${Object.keys(values).map((key) => `${key}=?`).join()} WHERE ${where}`, [...Object.values(values), ...params])).changes;
	}
	/** Tells open screens, here and on devices with live access, to look again. */
	changed() {
		this.version++;
		for (const listener of [...this.listeners]) listener();
	}
	subscribe(listener) {
		this.listeners.add(listener);
		return () => {
			this.listeners.delete(listener);
		};
	}
};
// src/core/old.ts
/** No shared database, or the device that started it. */
var isFirst = async (db) => {
	const row = await db.one("SELECT (SELECT value FROM sync_state WHERE key='on') AS sync, (SELECT value FROM sync_state WHERE key='num') AS num");
	return row.sync !== "1" || row.num === "1";
};
/** What the shop repaired before it could choose several kinds. */
async function oldKind(db) {
	const label = String(await db.value("SELECT value FROM settings WHERE key='asset_label'") ?? "Printer").trim();
	const plain = label.toLowerCase().replace(/s+$/, "");
	return {
		label,
		kind: PRESETS.find(([, name, plural]) => plain === name.toLowerCase() || plain === plural.toLowerCase().replace(/s+$/, ""))?.[0] ?? null
	};
}
var modelKey = (customer, brand, model) => `${customer ?? ""}\n${String(brand ?? "").toLowerCase()}\n${String(model ?? "").toLowerCase()}`;
/** Gives the items of jobs from before version 3 their kind and their device: the one with the same number, or the same model of the same customer when there is no number.
*  Devices find a doubled number, so only the first one links the others. */
async function linkDevices(db) {
	const rows = await db.all("SELECT p.*, j.customer_id, j.received_date FROM job_printers p JOIN service_jobs j ON j.id=p.job_id WHERE COALESCE(p.kind,'')='' ORDER BY j.received_date, p.id");
	if (!rows.length) return;
	const [first, kind] = [await isFirst(db), (await oldKind(db)).kind ?? "general"];
	const known = new Map((await db.all("SELECT * FROM assets")).map((row) => [row.serial_key || modelKey(row.customer_id, row.brand, row.model), {
		id: row.id,
		kind: row.kind
	}]));
	for (const row of rows) {
		const [number, brand, model] = [
			serialKey(row.serial_number),
			String(row.printer_brand ?? "").trim(),
			String(row.printer_model ?? "").trim()
		];
		if (!number && !first) continue;
		const key = number || modelKey(row.customer_id, brand, model);
		let asset = known.get(key);
		if (!asset && (number || brand || model)) {
			asset = {
				id: await db.add("assets", {
					kind,
					customer_id: row.customer_id,
					brand,
					model,
					serial: String(row.serial_number ?? "").trim(),
					serial_key: number || null,
					data: "{}",
					created_at: row.received_date
				}),
				kind
			};
			known.set(key, asset);
		} else if (asset && number && row.customer_id) await db.later("UPDATE assets SET customer_id=? WHERE id=? AND customer_id IS NOT ?", [
			row.customer_id,
			asset.id,
			row.customer_id
		]);
		await db.later("UPDATE job_printers SET asset_id=?, kind=? WHERE id=?", [
			asset?.id ?? null,
			asset?.kind ?? kind,
			row.id
		]);
	}
}
/** A record points to something that no longer exists: the first app did not look at what it left behind.
*  Attendance of deleted staff gets a locked account, a job goes on without a contact, and lines of a deleted job or sale go too. Returns what was changed. */
async function mendLink(db, table, rowid) {
	if (["service_jobs", "assets"].includes(table)) await db.run(`UPDATE ${table} SET customer_id=NULL WHERE id=?`, [rowid]);
	else if (table === "attendance") {
		const row = await db.one("SELECT * FROM attendance WHERE id=?", [rowid]);
		let name = String(row.username ?? "").trim() || "former staff";
		if (await db.one("SELECT 1 FROM users WHERE username=? COLLATE NOCASE", [name])) name += ` (deleted, ${shortId(row.user_id)})`;
		await db.run("INSERT INTO users(id,username,password_hash,is_admin,active) VALUES(?,?,'!',0,0)", [row.user_id, name]);
		return ["users", row.user_id];
	} else await db.run(`DELETE FROM ${table} WHERE rowid=?`, [rowid]);
	return [table, rowid];
}
async function mendLinks(db) {
	for (let broken = await db.all("PRAGMA foreign_key_check"); broken.length; broken = await db.all("PRAGMA foreign_key_check")) {
		const done = /* @__PURE__ */ new Set();
		for (const row of broken) {
			if (row.table === "attendance") {
				const user = await db.value("SELECT user_id FROM attendance WHERE id=?", [row.rowid]);
				if (done.has(`${user}`)) continue;
				done.add(`${user}`);
			}
			await mendLink(db, row.table, row.rowid);
		}
	}
}
/** The first app's admin flag, staff switches and office settings. `office` and `mail` are its two tables of settings. */
async function adoptFirst(db, office, mail) {
	const group = Object.fromEntries((await db.all("SELECT id,key FROM user_groups_def WHERE key IS NOT NULL")).map((row) => [row.key, row.id]));
	for (const user of await db.all("SELECT id,is_admin FROM users")) await db.run("INSERT OR IGNORE INTO group_members(group_id,user_id) VALUES(?,?)", [group[user.is_admin ? "admins" : "staff"], user.id]);
	const names = {
		printer_service: "service",
		cheques: "cheque",
		challans: "challan"
	};
	for (const part of new Set(String(office.disabled_features ?? "").split(",").map((one) => names[one.trim()] ?? one.trim()))) if (part && STAFF.some((perm) => perm.startsWith(`${part}.`))) await db.run("DELETE FROM group_permissions WHERE group_id=? AND perm LIKE ?", [group.staff, `${part}.%`]);
	const put = async (key, value) => {
		if (value !== null && value !== void 0 && value !== "") await db.run("INSERT OR IGNORE INTO settings VALUES(?,?)", [key, String(value)]);
	};
	for (const [from, to] of Object.entries({
		office_lat: "office_lat",
		office_lon: "office_lon",
		geo_radius_meters: "office_radius",
		office_start: "office_start",
		office_end: "office_end",
		grace_minutes: "grace",
		half_day_grace_minutes: "half_day_after",
		default_low_stock: "default_low_stock"
	})) await put(to, office[from]);
	for (const key of [
		"smtp_host",
		"smtp_port",
		"smtp_user",
		"smtp_pass",
		"smtp_to"
	]) await put(key, mail[key]);
	await db.run("UPDATE products SET godown_qty=COALESCE(godown_qty,0), office_qty=COALESCE(office_qty,0), quantity=COALESCE(quantity,0)");
	await db.run("UPDATE products SET godown_qty=godown_qty+(quantity-godown_qty-office_qty) WHERE quantity>godown_qty+office_qty");
	await db.run("UPDATE products SET quantity=godown_qty+office_qty");
}
/** Version 3 knows several kinds of items, keeps a record of every device, and separates customer details from the rest. */
async function toVersion3(db, fromFirst) {
	const saved = Object.fromEntries((await db.all("SELECT key,value FROM settings")).map((row) => [row.key, row.value]));
	const { label, kind } = await oldKind(db);
	if (kind) await db.run("UPDATE asset_kinds SET active=1 WHERE key=?", [kind]);
	else await db.run("UPDATE asset_kinds SET active=1, name=?, plural=? WHERE key='general'", [label || "Item", `${label || "Item"}s`]);
	const [lat, lon] = [Number(saved.office_lat), Number(saved.office_lon)];
	if (saved.office_lat && saved.office_lon && Number.isFinite(lat) && Number.isFinite(lon) && !await db.one("SELECT 1 FROM places")) await db.add("places", {
		name: "Office",
		lat,
		lon,
		radius: Math.trunc(Number(saved.office_radius)) || 200
	});
	if (!fromFirst) {
		const standard = Object.fromEntries(DEFAULT_GROUPS.map(([key, , , perms]) => [key, [...complete(perms)].filter((perm) => SINCE_3.includes(perm))]));
		for (const group of await db.all("SELECT id,key FROM user_groups_def WHERE COALESCE(key,'')<>'admins'")) {
			const held = (await db.all("SELECT perm FROM group_permissions WHERE group_id=?", [group.id])).map((row) => row.perm);
			const parts = new Set(held.map((perm) => perm.split(".")[0]));
			const extra = (standard[group.key] ?? ["clients.names", "clients.contact"]).filter((perm) => !["service", "attendance"].includes(perm.split(".")[0]) || parts.has(perm.split(".")[0]));
			if (held.includes("attendance.manage")) extra.push("attendance.pay");
			for (const perm of complete([...held, ...extra])) if (!held.includes(perm)) await db.run("INSERT OR IGNORE INTO group_permissions VALUES(?,?)", [group.id, perm]);
		}
	}
	await linkDevices(db);
}
// node_modules/@noble/hashes/esm/pbkdf2.js
/**
* PBKDF (RFC 2898). Can be used to create a key from password and salt.
* @module
*/
function pbkdf2Init(hash, _password, _salt, _opts) {
	ahash(hash);
	const { c, dkLen, asyncTick } = checkOpts({
		dkLen: 32,
		asyncTick: 10
	}, _opts);
	anumber(c);
	anumber(dkLen);
	anumber(asyncTick);
	if (c < 1) throw new Error("iterations (c) should be >= 1");
	const password = kdfInputToBytes(_password);
	const salt = kdfInputToBytes(_salt);
	const DK = new Uint8Array(dkLen);
	const PRF = hmac$1.create(hash, password);
	return {
		c,
		dkLen,
		asyncTick,
		DK,
		PRF,
		PRFSalt: PRF._cloneInto().update(salt)
	};
}
function pbkdf2Output(PRF, PRFSalt, DK, prfW, u) {
	PRF.destroy();
	PRFSalt.destroy();
	if (prfW) prfW.destroy();
	clean$1(u);
	return DK;
}
/**
* PBKDF2-HMAC: RFC 2898 key derivation function
* @param hash - hash function that would be used e.g. sha256
* @param password - password from which a derived key is generated
* @param salt - cryptographic salt
* @param opts - {c, dkLen} where c is work factor and dkLen is output message size
* @example
* const key = pbkdf2(sha256, 'password', 'salt', { dkLen: 32, c: Math.pow(2, 18) });
*/
function pbkdf2$1(hash, password, salt, opts) {
	const { c, dkLen, DK, PRF, PRFSalt } = pbkdf2Init(hash, password, salt, opts);
	let prfW;
	const arr = /* @__PURE__ */ new Uint8Array(4);
	const view = createView(arr);
	const u = new Uint8Array(PRF.outputLen);
	for (let ti = 1, pos = 0; pos < dkLen; ti++, pos += PRF.outputLen) {
		const Ti = DK.subarray(pos, pos + PRF.outputLen);
		view.setInt32(0, ti, false);
		(prfW = PRFSalt._cloneInto(prfW)).update(arr).digestInto(u);
		Ti.set(u.subarray(0, Ti.length));
		for (let ui = 1; ui < c; ui++) {
			PRF._cloneInto(prfW).update(u).digestInto(u);
			for (let i = 0; i < Ti.length; i++) Ti[i] ^= u[i];
		}
	}
	return pbkdf2Output(PRF, PRFSalt, DK, prfW, u);
}
// node_modules/@noble/hashes/esm/scrypt.js
/**
* RFC 7914 Scrypt KDF. Can be used to create a key from password and salt.
* @module
*/
function XorAndSalsa(prev, pi, input, ii, out, oi) {
	let y00 = prev[pi++] ^ input[ii++], y01 = prev[pi++] ^ input[ii++];
	let y02 = prev[pi++] ^ input[ii++], y03 = prev[pi++] ^ input[ii++];
	let y04 = prev[pi++] ^ input[ii++], y05 = prev[pi++] ^ input[ii++];
	let y06 = prev[pi++] ^ input[ii++], y07 = prev[pi++] ^ input[ii++];
	let y08 = prev[pi++] ^ input[ii++], y09 = prev[pi++] ^ input[ii++];
	let y10 = prev[pi++] ^ input[ii++], y11 = prev[pi++] ^ input[ii++];
	let y12 = prev[pi++] ^ input[ii++], y13 = prev[pi++] ^ input[ii++];
	let y14 = prev[pi++] ^ input[ii++], y15 = prev[pi++] ^ input[ii++];
	let x00 = y00, x01 = y01, x02 = y02, x03 = y03, x04 = y04, x05 = y05, x06 = y06, x07 = y07, x08 = y08, x09 = y09, x10 = y10, x11 = y11, x12 = y12, x13 = y13, x14 = y14, x15 = y15;
	for (let i = 0; i < 8; i += 2) {
		x04 ^= rotl(x00 + x12 | 0, 7);
		x08 ^= rotl(x04 + x00 | 0, 9);
		x12 ^= rotl(x08 + x04 | 0, 13);
		x00 ^= rotl(x12 + x08 | 0, 18);
		x09 ^= rotl(x05 + x01 | 0, 7);
		x13 ^= rotl(x09 + x05 | 0, 9);
		x01 ^= rotl(x13 + x09 | 0, 13);
		x05 ^= rotl(x01 + x13 | 0, 18);
		x14 ^= rotl(x10 + x06 | 0, 7);
		x02 ^= rotl(x14 + x10 | 0, 9);
		x06 ^= rotl(x02 + x14 | 0, 13);
		x10 ^= rotl(x06 + x02 | 0, 18);
		x03 ^= rotl(x15 + x11 | 0, 7);
		x07 ^= rotl(x03 + x15 | 0, 9);
		x11 ^= rotl(x07 + x03 | 0, 13);
		x15 ^= rotl(x11 + x07 | 0, 18);
		x01 ^= rotl(x00 + x03 | 0, 7);
		x02 ^= rotl(x01 + x00 | 0, 9);
		x03 ^= rotl(x02 + x01 | 0, 13);
		x00 ^= rotl(x03 + x02 | 0, 18);
		x06 ^= rotl(x05 + x04 | 0, 7);
		x07 ^= rotl(x06 + x05 | 0, 9);
		x04 ^= rotl(x07 + x06 | 0, 13);
		x05 ^= rotl(x04 + x07 | 0, 18);
		x11 ^= rotl(x10 + x09 | 0, 7);
		x08 ^= rotl(x11 + x10 | 0, 9);
		x09 ^= rotl(x08 + x11 | 0, 13);
		x10 ^= rotl(x09 + x08 | 0, 18);
		x12 ^= rotl(x15 + x14 | 0, 7);
		x13 ^= rotl(x12 + x15 | 0, 9);
		x14 ^= rotl(x13 + x12 | 0, 13);
		x15 ^= rotl(x14 + x13 | 0, 18);
	}
	out[oi++] = y00 + x00 | 0;
	out[oi++] = y01 + x01 | 0;
	out[oi++] = y02 + x02 | 0;
	out[oi++] = y03 + x03 | 0;
	out[oi++] = y04 + x04 | 0;
	out[oi++] = y05 + x05 | 0;
	out[oi++] = y06 + x06 | 0;
	out[oi++] = y07 + x07 | 0;
	out[oi++] = y08 + x08 | 0;
	out[oi++] = y09 + x09 | 0;
	out[oi++] = y10 + x10 | 0;
	out[oi++] = y11 + x11 | 0;
	out[oi++] = y12 + x12 | 0;
	out[oi++] = y13 + x13 | 0;
	out[oi++] = y14 + x14 | 0;
	out[oi++] = y15 + x15 | 0;
}
function BlockMix(input, ii, out, oi, r) {
	let head = oi + 0;
	let tail = oi + 16 * r;
	for (let i = 0; i < 16; i++) out[tail + i] = input[ii + (2 * r - 1) * 16 + i];
	for (let i = 0; i < r; i++, head += 16, ii += 16) {
		XorAndSalsa(out, tail, input, ii, out, head);
		if (i > 0) tail += 16;
		XorAndSalsa(out, head, input, ii += 16, out, tail);
	}
}
function scryptInit(password, salt, _opts) {
	const { N, r, p, dkLen, asyncTick, maxmem, onProgress } = checkOpts({
		dkLen: 32,
		asyncTick: 10,
		maxmem: 1024 ** 3 + 1024
	}, _opts);
	anumber(N);
	anumber(r);
	anumber(p);
	anumber(dkLen);
	anumber(asyncTick);
	anumber(maxmem);
	if (onProgress !== void 0 && typeof onProgress !== "function") throw new Error("progressCb should be function");
	const blockSize = 128 * r;
	const blockSize32 = blockSize / 4;
	const pow32 = Math.pow(2, 32);
	if (N <= 1 || (N & N - 1) !== 0 || N > pow32) throw new Error("Scrypt: N must be larger than 1, a power of 2, and less than 2^32");
	if (p < 0 || p > (pow32 - 1) * 32 / blockSize) throw new Error("Scrypt: p must be a positive integer less than or equal to ((2^32 - 1) * 32) / (128 * r)");
	if (dkLen < 0 || dkLen > (pow32 - 1) * 32) throw new Error("Scrypt: dkLen should be positive integer less than or equal to (2^32 - 1) * 32");
	if (blockSize * (N + p) > maxmem) throw new Error("Scrypt: memused is bigger than maxMem. Expected 128 * r * (N + p) > maxmem of " + maxmem);
	const B = pbkdf2$1(sha256, password, salt, {
		c: 1,
		dkLen: blockSize * p
	});
	const B32 = u32(B);
	const V = u32(new Uint8Array(blockSize * N));
	const tmp = u32(new Uint8Array(blockSize));
	let blockMixCb = () => {};
	if (onProgress) {
		const totalBlockMix = 2 * N * p;
		const callbackPer = Math.max(Math.floor(totalBlockMix / 1e4), 1);
		let blockMixCnt = 0;
		blockMixCb = () => {
			blockMixCnt++;
			if (onProgress && (!(blockMixCnt % callbackPer) || blockMixCnt === totalBlockMix)) onProgress(blockMixCnt / totalBlockMix);
		};
	}
	return {
		N,
		r,
		p,
		dkLen,
		blockSize32,
		V,
		B32,
		B,
		tmp,
		blockMixCb,
		asyncTick
	};
}
function scryptOutput(password, dkLen, B, V, tmp) {
	const res = pbkdf2$1(sha256, password, B, {
		c: 1,
		dkLen
	});
	clean$1(B, V, tmp);
	return res;
}
/**
* Scrypt KDF from RFC 7914. Async version.
* @example
* await scryptAsync('password', 'salt', { N: 2**18, r: 8, p: 1, dkLen: 32 });
*/
async function scryptAsync(password, salt, opts) {
	const { N, r, p, dkLen, blockSize32, V, B32, B, tmp, blockMixCb, asyncTick } = scryptInit(password, salt, opts);
	swap32IfBE(B32);
	for (let pi = 0; pi < p; pi++) {
		const Pi = blockSize32 * pi;
		for (let i = 0; i < blockSize32; i++) V[i] = B32[Pi + i];
		let pos = 0;
		await asyncLoop(N - 1, asyncTick, () => {
			BlockMix(V, pos, V, pos += blockSize32, r);
			blockMixCb();
		});
		BlockMix(V, (N - 1) * blockSize32, B32, Pi, r);
		blockMixCb();
		await asyncLoop(N, asyncTick, () => {
			const j = B32[Pi + blockSize32 - 16] % N;
			for (let k = 0; k < blockSize32; k++) tmp[k] = B32[Pi + k] ^ V[j * blockSize32 + k];
			BlockMix(tmp, 0, B32, Pi, r);
			blockMixCb();
		});
	}
	swap32IfBE(B32);
	return scryptOutput(password, dkLen, B, V, tmp);
}
// src/core/password.ts
var encoder$4 = new TextEncoder();
/** Tests use fewer rounds. */
var hashing = { rounds: 6e5 };
async function pbkdf2(password, salt, rounds, hash) {
	const key = await crypto.subtle.importKey("raw", encoder$4.encode(password), "PBKDF2", false, ["deriveBits"]);
	const size = {
		"SHA-1": 160,
		"SHA-256": 256,
		"SHA-512": 512
	}[hash] ?? 256;
	return hex(new Uint8Array(await crypto.subtle.deriveBits({
		name: "PBKDF2",
		hash,
		salt: encoder$4.encode(salt),
		iterations: rounds
	}, key, size)));
}
async function hashPassword(password) {
	const salt = newToken(12).replace(/[^A-Za-z0-9]/g, "x");
	return `pbkdf2:sha256:${hashing.rounds}$${salt}$${await pbkdf2(password, salt, hashing.rounds, "SHA-256")}`;
}
async function checkPassword(saved, password) {
	const [method, salt, want] = String(saved ?? "").split("$");
	if (!salt || !want) return false;
	const [name, ...options] = method.split(":");
	let got = "";
	if (name === "scrypt") {
		const [N, r, p] = [
			Number(options[0] ?? 32768),
			Number(options[1] ?? 8),
			Number(options[2] ?? 1)
		];
		if (!(N <= 1 << 20 && r <= 32 && p <= 16)) return false;
		got = hex(await scryptAsync(encoder$4.encode(password), encoder$4.encode(salt), {
			N,
			r,
			p,
			dkLen: 64
		}));
	} else if (name === "pbkdf2") {
		const hash = {
			sha1: "SHA-1",
			sha256: "SHA-256",
			sha512: "SHA-512"
		}[options[0] ?? "sha256"];
		if (!hash) return false;
		got = await pbkdf2(password, salt, Number(options[1] ?? 26e4), hash);
	} else return false;
	let different = got.length ^ want.length;
	for (let i = 0; i < want.length; i++) different |= (got.charCodeAt(i) || 0) ^ want.charCodeAt(i);
	return different === 0;
}
function goodPassword(first, second) {
	const password = String(first ?? "");
	if (password.length < 8) throw new UserError("Use a password with at least 8 characters.");
	if (password !== String(second ?? "")) throw new UserError("The two passwords do not match.");
	return password;
}
function goodName$1(typed) {
	const name = String(typed ?? "").trim();
	if (!/^[\p{L}\p{N}_.\- ]{2,40}$/u.test(name)) throw new UserError("A username needs 2 to 40 letters, numbers, dots or dashes.");
	return name;
}
// src/core/assets.ts
async function getAsset(c, id) {
	const row = id ? await c.db.one("SELECT * FROM assets WHERE id=?", [id]) : null;
	return row && {
		...row,
		data: json(row.data, {})
	};
}
function assetName(c, asset) {
	const name = `${asset.brand ?? ""} ${asset.model ?? ""}`.trim() || kindOf(c, asset.kind).name;
	return asset.serial ? `${name} (${asset.serial})` : name;
}
/** Finds the device of a job, or adds it. A device that comes in with someone else now belongs to them.
*  `clear`: the form showed what is saved, so a field that came back empty was emptied on purpose. */
async function keepAsset(c, { customer, kind, brand, model, serial, data, clear = false }) {
	const number = serialKey(serial) || null;
	if (!number && !brand && !model) return null;
	const found = number ? await c.db.one("SELECT * FROM assets WHERE serial_key=?", [number]) : await c.db.one("SELECT * FROM assets WHERE serial_key IS NULL AND customer_id IS ? AND brand=? COLLATE NOCASE AND model=? COLLATE NOCASE", [
		customer,
		brand,
		model
	]);
	if (!found) return c.db.add("assets", {
		kind: kind.key,
		customer_id: customer,
		brand,
		model,
		serial,
		serial_key: number,
		data: JSON.stringify(data),
		created_at: c.now()
	});
	const known = clear ? kind.fields.map((field) => field.key) : [];
	const merged = {
		...Object.fromEntries(Object.entries(json(found.data, {})).filter(([key]) => !known.includes(key))),
		...data
	};
	const now = {
		kind: kind.key,
		customer_id: customer ?? found.customer_id,
		brand: brand || found.brand,
		model: model || found.model,
		serial,
		data: JSON.stringify(merged)
	};
	if (Object.entries(now).some(([key, value]) => found[key] !== value)) await c.db.set("assets", now, "id=?", [found.id]);
	return found.id;
}
/** Devices for a typed or scanned number: the exact one, or those that end with it when at least 4 characters were given. */
async function findAssets(c, typed) {
	const key = serialKey(typed);
	if (key.length < 3) return [];
	const exact = await c.db.all("SELECT * FROM assets WHERE serial_key=?", [key]);
	return exact.length || key.length < 4 ? exact : c.db.all("SELECT * FROM assets WHERE substr(serial_key,-?)=? ORDER BY id DESC LIMIT 10", [key.length, key]);
}
/** All jobs of a device, without customer or prices. */
async function visits(c, id) {
	return (await c.db.all(`SELECT j.id, j.job_number, j.received_date, j.actual_completion, j.status, j.title, j.problem_description, j.outcome, j.technician, j.created_by, j.place_id,
    p.data, p.kind, p.printer_status FROM job_printers p JOIN service_jobs j ON j.id=p.job_id WHERE p.asset_id=? ORDER BY j.received_date DESC, j.id DESC`, [id])).map((row) => ({
		...row,
		data: json(row.data, {})
	}));
}
/** The last reading, and units per day from earlier visits. Per day is null when there is not enough to go by. */
async function usage(c, id, kind) {
	const points = (await visits(c, id)).map((row) => ({
		at: day(row.received_date),
		value: readingOf(kind, row.data).value
	})).filter((row) => row.at && row.value !== null);
	if (!points.length) return {
		last: null,
		perDay: null
	};
	points.sort((a, b) => a.at < b.at ? -1 : a.at > b.at ? 1 : a.value - b.value);
	const [first, last] = [points[0], points.at(-1)];
	const days = daysBetween(first.at, last.at);
	return {
		last: last.value,
		perDay: days >= 20 && last.value > first.value ? (last.value - first.value) / days : null
	};
}
var assetSummary = (c, asset) => shown(kindOf(c, asset.kind), asset.data).map(([label, value]) => `${label} ${value}`).join(" · ");
async function lastVisit(c, id) {
	return nice(await c.db.value("SELECT MAX(j.received_date) FROM job_printers p JOIN service_jobs j ON j.id=p.job_id WHERE p.asset_id=?", [id]));
}
// src/core/remind.ts
var SELECT_REMINDERS = `SELECT r.*, (SELECT place_id FROM service_jobs WHERE id=r.job_id) AS job_place, c.name AS customer_name, c.phone AS customer_phone, c.email AS customer_email, a.kind, a.brand, a.model, a.serial
  FROM reminders r JOIN customers c ON c.id=r.customer_id LEFT JOIN assets a ON a.id=r.asset_id`;
var ahead = (c) => Number(c.cfg.remind_ahead || 7);
var itemOf = (c, row) => row.asset_id && row.kind !== null ? assetName(c, row) : "";
/** A message of the shop with its names filled in. */
function fill(c, template, values) {
	let out = c.cfg[template];
	for (const [key, value] of Object.entries({
		company: c.cfg.company,
		phone: c.cfg.company_phone,
		review: c.cfg.review_link,
		...values
	})) out = out.replaceAll(`{${key}}`, String(value ?? ""));
	return out.replaceAll("  ", " ").split("\n").map((line) => line.trimEnd()).join("\n").trim();
}
function reminderText(c, row) {
	const due = nice(row.due_date) + (row.due_reading ? ` or at ${qty(row.due_reading)} ${readingOf(kindOf(c, row.kind), {}).unit}`.trimEnd() : "");
	const title = row.title;
	const loud = title.slice(0, 2) === title.slice(0, 2).toUpperCase() && title.slice(0, 2) !== title.slice(0, 2).toLowerCase();
	return fill(c, "msg_reminder", {
		name: row.customer_name,
		item: itemOf(c, row) || "service",
		title: loud ? title : title.slice(0, 1).toLowerCase() + title.slice(1),
		date: due
	});
}
async function put$2(c, { asset, title, due, reading = null, months = 0, days = 0 }, { customer, job = null, field = "auto", notes = "", by = "" }) {
	const same = await c.db.one("SELECT id FROM reminders WHERE status='open' AND customer_id=? AND asset_id IS ? AND field=? AND title=? COLLATE NOCASE", [
		customer,
		asset,
		field,
		title
	]);
	if (same) await c.db.set("reminders", {
		due_date: due,
		due_reading: reading,
		job_id: job,
		repeat_months: months,
		repeat_days: days
	}, "id=?", [same.id]);
	else await c.db.add("reminders", {
		customer_id: customer,
		asset_id: asset,
		job_id: job,
		title,
		field,
		due_date: due,
		due_reading: reading,
		repeat_months: months,
		repeat_days: days,
		notes,
		created_by: by,
		created_at: c.now()
	});
}
/** Work this long before its date still counts as that service: a month, and less for what comes back more often. */
var early = (days) => days ? Math.min(30, Math.trunc(days / 4)) : 30;
/** What this job was waited for is done: the same work, and everything that was due by about now. */
async function finishOld(c, asset, job, title) {
	if (asset === null) return;
	for (const row of await c.db.all("SELECT * FROM reminders WHERE asset_id=? AND field='auto' AND status='open' AND COALESCE(job_id,0)<>?", [asset, job])) if (plain$2(row.title) === plain$2(title) || row.due_date <= addDays(c.today(), early(row.repeat_days))) await finish(c, row.id, job);
}
var finish = (c, id, job) => c.db.run("UPDATE reminders SET status='done', closed_at=?, result_job_id=? WHERE id=?", [
	c.now(),
	job,
	id
]);
var plain$2 = (value) => String(value ?? "").trim().toLowerCase();
/** The same day some months on, as often as it takes to get past a day. */
function laterThan(last, months, past) {
	let next = monthsLater(day(last) ?? past, months);
	while (next <= past) next = monthsLater(next, months);
	return next;
}
/** After so many months, or earlier when the vehicle or machine will have run far enough by then. */
async function when(c, from, months, kind, asset) {
	let due = monthsLater(from, months);
	if (!kind?.remind_reading || !asset) return {
		due,
		reading: null
	};
	const { last, perDay } = await usage(c, asset, kind);
	if (last === null) return {
		due,
		reading: null
	};
	if (perDay) {
		const [soonest, reached] = [addDays(from, 14), addDays(from, Math.min(36500, Math.round(kind.remind_reading / perDay)))];
		if (reached < due) due = reached;
		if (due < soonest) due = soonest;
	}
	return {
		due,
		reading: last + kind.remind_reading
	};
}
/** The next service as it was chosen for a job. '' is as usual, 'none' is none, 90d is so many days after the work, and otherwise it is a date. */
function readNext(a) {
	const mode = [
		"days",
		"date",
		"none"
	].includes(a.next_mode) ? a.next_mode : "";
	if (mode === "" || mode === "none") return {
		next_service: mode,
		next_title: "",
		next_repeat: 0
	};
	const on = day(text$1(a.next_date));
	if (mode === "date" && !on) throw new UserError(text$1(a.next_date) ? "Next service is not a valid date." : "Choose the date of the next service.");
	return {
		next_service: mode === "date" ? on : `${whole(a.next_days, "Days until the next service", {
			low: 1,
			high: 3650
		})}d`,
		next_title: text$1(a.next_title, 120),
		next_repeat: ["", "0"].includes(text$1(a.next_repeat)) ? 0 : whole(a.next_repeat, "Days between two services", {
			low: 1,
			high: 3650
		})
	};
}
/** What a job leads to when it is done: the next services, and the repeating reminders that end with it. */
async function plansOf(c, job) {
	const { db } = c;
	if (!job.customer_id) return {
		plans: [],
		ended: []
	};
	const from = day(job.actual_completion) ?? c.today();
	const items = await db.all("SELECT * FROM job_printers WHERE job_id=? AND printer_status<>'Cancelled' ORDER BY sort_order", [job.id]);
	const all = items.length ? items.map((item) => ({
		asset: item.asset_id ?? null,
		kind: kindOf(c, item.kind)
	})) : [{
		asset: null,
		kind: null
	}];
	const assets = all.map((one) => one.asset);
	const done = /* @__PURE__ */ new Set([
		...(await db.all("SELECT item_description FROM estimates WHERE job_id=?", [job.id])).map((row) => plain$2(row.item_description)),
		plain$2(job.title),
		...String(job.title ?? "").split(",").map(plain$2)
	]);
	const same = (row) => done.has(plain$2(row.title)) && (row.asset_id !== null || row.customer_id === job.customer_id);
	const ended = (await db.all(`SELECT * FROM reminders WHERE (result_job_id=? AND (COALESCE(repeat_days,0)>0 OR (field='' AND COALESCE(repeat_months,0)>0)))
    OR (status='open' AND field='auto' AND COALESCE(repeat_days,0)>0 AND COALESCE(job_id,0)<>? AND (asset_id IS NULL AND customer_id=? OR asset_id IN (${assets.map(() => "?").join()}))) ORDER BY id`, [
		job.id,
		job.id,
		job.customer_id,
		...assets
	])).filter((row) => row.status !== "cancelled" && (row.result_job_id === job.id || assets.includes(row.asset_id) && (same(row) || row.asset_id !== null && row.due_date <= addDays(c.today(), early(row.repeat_days)))));
	if (job.next_service === "none") return {
		plans: [],
		ended: ended.filter((row) => row.result_job_id === job.id || same(row))
	};
	const after = /^(\d+)d$/.exec(job.next_service ?? "");
	const chosen = after ? addDays(from, Number(after[1])) : day(job.next_service);
	if (chosen) return {
		plans: all.map(({ asset }) => ({
			asset,
			title: job.next_title || job.title || "Service",
			due: chosen,
			days: job.next_repeat || 0
		})),
		ended
	};
	const plans = ended.map((row) => ({
		asset: row.asset_id,
		title: row.title,
		days: row.repeat_days || 0,
		months: row.repeat_days ? 0 : row.repeat_months,
		due: row.repeat_days ? addDays(from, row.repeat_days) : laterThan(row.due_date, row.repeat_months, from)
	}));
	const services = (await db.all("SELECT * FROM services WHERE remind_months>0")).filter((row) => done.has(plain$2(row.name)));
	for (const { asset, kind } of all) {
		const has = plans.filter((plan) => plan.asset === asset);
		const mine = services.filter((row) => !row.kind || !kind || row.kind === kind.key);
		for (const service of mine) if (!has.some((plan) => plain$2(plan.title) === plain$2(service.name))) plans.push({
			asset,
			title: service.name,
			months: service.remind_months,
			...await when(c, from, service.remind_months, kind, asset)
		});
		if (mine.length || has.length || !kind?.remind_months) continue;
		if ((await db.all("SELECT * FROM reminders WHERE asset_id IS ? AND field='auto' AND status='open' AND customer_id=?", [asset, job.customer_id])).some((row) => asset === null || row.job_id === job.id || row.due_date > addDays(c.today(), early(row.repeat_days)))) continue;
		plans.push({
			asset,
			title: "Service",
			months: kind.remind_months,
			...await when(c, from, kind.remind_months, kind, asset)
		});
	}
	return {
		plans,
		ended
	};
}
/** Keeps reminders in step with a job. When the work is done the next service is planned, and when it is opened again that plan is withdrawn. */
async function afterJob(c, id) {
	const { db } = c;
	const job = await db.one("SELECT * FROM service_jobs WHERE id=?", [id]);
	if (!DONE.includes(job.status)) {
		await db.run("DELETE FROM reminders WHERE job_id=? AND status='open'", [id]);
		await db.run("UPDATE reminders SET status='open', closed_at='' WHERE result_job_id=? AND status='done'", [id]);
		return;
	}
	await db.run("UPDATE reminders SET status='done', closed_at=? WHERE result_job_id=? AND status='open'", [c.now(), id]);
	await db.run("DELETE FROM reminders WHERE job_id=? AND status='open' AND sent_count=0", [id]);
	const { plans, ended } = await plansOf(c, job);
	for (const row of ended) if (row.status === "open") await finish(c, row.id, id);
	for (const plan of plans) await finishOld(c, plan.asset, id, plan.title);
	for (const plan of plans) await put$2(c, plan, {
		customer: job.customer_id,
		job: id
	});
}
/** Dates such as the insurance of a car become reminders of their own. */
async function expiries(c, asset) {
	const row = asset ? await c.db.one("SELECT * FROM assets WHERE id=?", [asset]) : null;
	if (!row) return;
	const data = json(row.data, {});
	for (const field of kindOf(c, row.kind).fields.filter((one) => one.remind)) {
		const ends = day(data[field.key]);
		let old = await c.db.one("SELECT * FROM reminders WHERE asset_id=? AND field=? AND status='open'", [asset, field.key]);
		if (old && (!ends || !row.customer_id || old.due_date !== ends || old.customer_id !== row.customer_id)) {
			await c.db.run("DELETE FROM reminders WHERE id=?", [old.id]);
			old = null;
		}
		if (!ends || !row.customer_id || old || ends < addDays(c.today(), -60)) continue;
		if (await c.db.one("SELECT 1 FROM reminders WHERE asset_id=? AND field=? AND due_date=?", [
			asset,
			field.key,
			ends
		])) continue;
		await put$2(c, {
			asset,
			title: `${field.label.replace(" valid until", "")} renewal`,
			due: ends
		}, {
			customer: row.customer_id,
			field: field.key
		});
	}
}
/** A reminder belongs to the location where the job was. One without a job is for everybody. */
function here(c, all = false) {
	const at = "COALESCE((SELECT place_id FROM service_jobs WHERE id=r.job_id),0)";
	const rule = all ? within$1(c, at) : shownAt(c, at);
	return ["1=1", "1=1 AND 1=1"].includes(rule) ? "1=1" : `(r.job_id IS NULL OR (${rule}))`;
}
var dueCount = (c) => c.db.value(`SELECT COUNT(*) FROM reminders r WHERE r.status='open' AND r.due_date<=? AND ${here(c)}`, [addDays(c.today(), ahead(c))]);
var markSent = (c, id, channel) => c.db.run("UPDATE reminders SET sent_count=COALESCE(sent_count,0)+1, last_sent=?, last_channel=? WHERE id=?", [
	c.now(),
	channel,
	id
]);
/** Closes a reminder. One that repeats comes back with the next date: a number of days counts from today, months from its own date. True when it does. */
async function finishReminder(c, row, status) {
	await c.db.set("reminders", {
		status,
		closed_at: c.now()
	}, "id=?", [row.id]);
	if (status !== "done" || !(row.repeat_days || row.repeat_months)) return false;
	await put$2(c, {
		asset: row.asset_id,
		title: row.title,
		months: row.repeat_days ? 0 : row.repeat_months,
		days: row.repeat_days,
		due: row.repeat_days ? addDays(c.today(), row.repeat_days) : laterThan(row.due_date, row.repeat_months, c.today())
	}, {
		customer: row.customer_id,
		field: row.field,
		notes: row.notes,
		by: row.created_by
	});
	return true;
}
// src/net/address.ts
var PORTS = {
	postgres: "5432",
	mysql: "3306"
};
var plain$1 = (text = "") => {
	try {
		return decodeURIComponent(text);
	} catch {
		return text;
	}
};
/** Providers put a placeholder such as [YOUR-PASSWORD] where the password goes. */
var secret = (text) => /^(\[.*\]|<.*>|\*+)$/.test(text) ? "" : text;
var encryption = (mode) => !mode ? {} : { tls: /^disabled?$/i.test(mode) ? "off" : "verify" };
/** Reads postgresql://user:password@host:port/name, the same for MySQL, or host=... user=... dbname=... Null when it is neither. */
function readAddress(text) {
	const line = text.trim().replace(/^(?:export\s+)?(?:DATABASE_URL|POSTGRES(?:QL)?_URL|MYSQL_URL|MARIADB_URL)\s*=\s*/i, "").replace(/^psql\s+/i, "").replace(/^(["'])(.*)\1$/s, "$2").trim();
	const url = /^(postgres(?:ql)?|mysql|mariadb):\/\/([^:@/]+)(?::(.*))?@([^:/?@,\s]+)(?::(\d+))?(?:\/([^?\s]*))?(?:\?(\S*))?$/i.exec(line);
	if (url) {
		const [, kind, user, password, host, port, database, query] = url;
		const engine = /^postgres/i.test(kind) ? "postgres" : "mysql";
		const options = new URLSearchParams(query ?? "");
		return {
			engine,
			host,
			port: port ?? PORTS[engine],
			database: plain$1(database),
			user: plain$1(user),
			password: secret(plain$1(password)),
			...encryption(options.get("sslmode") ?? options.get("ssl-mode"))
		};
	}
	const words = new Map([...line.matchAll(/(\w+)\s*=\s*(?:'((?:[^'\\]|\\.)*)'|(\S+))/g)].map(([, key, quoted, bare]) => [key.toLowerCase(), quoted?.replace(/\\(.)/g, "$1") ?? bare]));
	const [host, user] = [words.get("host"), words.get("user")];
	if (!host || !user || host.includes(",")) return null;
	return {
		engine: "postgres",
		host,
		port: words.get("port") ?? PORTS.postgres,
		database: words.get("dbname") ?? "",
		user,
		password: secret(words.get("password") ?? ""),
		...encryption(words.get("sslmode"))
	};
}
// src/net/socket.ts
/** The way to the books through the office computer. The database login itself never leaves that computer. */
/** An answer from the server itself, as opposed to a lost connection. */
var DatabaseError = class extends Error {
	code;
	constructor(message, code) {
		super(message);
		this.name = "DatabaseError";
		this.code = code;
	}
};
function isPrivateHost(host) {
	const name = host.toLowerCase();
	if (name === "localhost" || name === "::1" || /^[a-z0-9-]+\.local$/.test(name)) return true;
	const parts = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(name)?.slice(1).map(Number);
	if (!parts || parts.some((part) => part > 255)) return false;
	const [a, b] = parts;
	return a === 127 || a === 10 || a === 192 && b === 168 || a === 172 && b >= 16 && b <= 31;
}
// src/net/my.ts
var encoder$3 = new TextEncoder();
var decoder$2 = new TextDecoder();
var MAX_REPLY = 268435456;
var FULL = 0xffffff;
var FLAGS = 565775;
var TLS$1 = 2048;
var UTF8MB4 = 45;
var join$1 = (...parts) => {
	const result = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
	let offset = 0;
	for (const part of parts) {
		result.set(part, offset);
		offset += part.length;
	}
	return result;
};
var digest$1 = async (method, ...parts) => new Uint8Array(await crypto.subtle.digest(method, join$1(...parts)));
var xor = (a, b) => Uint8Array.from(a, (byte, i) => byte ^ b[i % b.length]);
var int32$1 = (value) => Uint8Array.of(value & 255, value >>> 8 & 255, value >>> 16 & 255, value >>> 24);
var ended = (text) => {
	if (text.includes("\0")) throw new Error("Text cannot contain a null character.");
	return encoder$3.encode(text + "\0");
};
/** The value as a literal that no server setting can read differently. */
function literal(value) {
	if (value === null) return "NULL";
	if (typeof value === "number") {
		if (!Number.isSafeInteger(value)) throw new Error("Not a whole number.");
		return String(value);
	}
	if (!value) return "''";
	let hex = "";
	for (const byte of encoder$3.encode(value)) hex += byte.toString(16).padStart(2, "0");
	return `_utf8mb4 0x${hex}`;
}
/** Reads the fields of one packet in order. */
var Reader = class {
	at = 0;
	bytes;
	constructor(bytes) {
		this.bytes = bytes;
	}
	int(size) {
		let value = 0;
		for (let i = size - 1; i >= 0; i--) value = value * 256 + this.bytes[this.at + i];
		this.at += size;
		return value;
	}
	take(size) {
		const part = this.bytes.subarray(this.at, this.at + size);
		this.at += size;
		return part;
	}
	toNull() {
		const end = this.bytes.indexOf(0, this.at);
		const part = this.bytes.subarray(this.at, end < 0 ? void 0 : end);
		this.at += part.length + 1;
		return part;
	}
	/** A length, or null where the row holds NULL. */
	size() {
		const first = this.int(1);
		return first < 251 ? first : first === 251 ? null : this.int(first === 252 ? 2 : first === 253 ? 3 : 8);
	}
	text() {
		const size = this.size();
		return size === null ? null : decoder$2.decode(this.take(size));
	}
	rest() {
		return this.bytes.subarray(this.at);
	}
};
var MyClient = class MyClient {
	chunks = [];
	buffered = 0;
	broken = false;
	sequence = 0;
	socket;
	constructor(socket) {
		this.socket = socket;
	}
	static async open(connect, login) {
		const client = new MyClient(await connect(login));
		try {
			await client.signIn(login);
			await client.query("SET NAMES utf8mb4, time_zone = '+00:00', sql_mode = 'STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION'");
			await client.query("SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED");
			return client;
		} catch (error) {
			await client.close();
			throw error;
		}
	}
	async take(size) {
		while (this.buffered < size) {
			const chunk = await this.socket.read();
			if (!chunk) {
				this.broken = true;
				throw new Error("The database closed the connection.");
			}
			this.chunks.push(chunk);
			this.buffered += chunk.length;
		}
		const all = this.chunks.length === 1 ? this.chunks[0] : join$1(...this.chunks);
		this.chunks = [all.subarray(size)];
		this.buffered -= size;
		return all.subarray(0, size);
	}
	async receive() {
		const parts = [];
		for (let total = 0;;) {
			const head = await this.take(4);
			const size = head[0] | head[1] << 8 | head[2] << 16;
			total += size;
			if (head[3] !== this.sequence || total > MAX_REPLY) {
				this.broken = true;
				throw new Error("The server did not reply like a MySQL database.");
			}
			this.sequence = this.sequence + 1 & 255;
			parts.push(await this.take(size));
			if (size < FULL) return parts.length === 1 ? parts[0] : join$1(...parts);
		}
	}
	async send(body) {
		const parts = [];
		for (let at = 0;; at += FULL) {
			const part = body.subarray(at, at + FULL);
			parts.push(int32$1(part.length).with(3, this.sequence), part);
			this.sequence = this.sequence + 1 & 255;
			if (part.length < FULL) break;
		}
		await this.socket.write(join$1(...parts));
	}
	static error(body) {
		const reader = new Reader(body);
		reader.at = 1;
		const code = reader.int(2);
		const text = decoder$2.decode(reader.rest());
		return new DatabaseError(text.startsWith("#") ? text.slice(6) : text, String(code));
	}
	async signIn({ user, password, database, tls }) {
		const encrypted = tls !== "off";
		const greeting = await this.receive();
		if (greeting[0] === 255) throw MyClient.error(greeting);
		if (greeting[0] !== 10) throw new Error("The server did not reply like a MySQL database.");
		const reader = new Reader(greeting);
		reader.at = 1;
		reader.toNull();
		reader.at += 4;
		let nonce = join$1(reader.take(8));
		reader.at += 8;
		const size = reader.int(1);
		reader.at += 10;
		nonce = join$1(nonce, reader.take(Math.max(13, size - 8)).subarray(0, 12));
		let method = decoder$2.decode(reader.toNull()) || "mysql_native_password";
		const secret = encoder$3.encode(password.normalize("NFC"));
		const prove = async () => {
			if (!secret.length) return /* @__PURE__ */ new Uint8Array();
			if (method === "mysql_native_password") {
				const once = await digest$1("SHA-1", secret);
				return xor(once, await digest$1("SHA-1", nonce, await digest$1("SHA-1", once)));
			}
			const once = await digest$1("SHA-256", secret);
			return xor(once, await digest$1("SHA-256", await digest$1("SHA-256", once), nonce));
		};
		const known = () => ["mysql_native_password", "caching_sha2_password"].includes(method);
		if (!known()) method = "caching_sha2_password";
		const first = await prove();
		if (encrypted) this.sequence = 2;
		await this.send(join$1(int32$1(FLAGS | (encrypted ? TLS$1 : 0)), int32$1(0x40000000), Uint8Array.of(UTF8MB4), /* @__PURE__ */ new Uint8Array(23), ended(user), Uint8Array.of(first.length), first, ended(database), ended(method)));
		for (;;) {
			const reply = await this.receive();
			if (reply[0] === 0) return;
			if (reply[0] === 255) throw MyClient.error(reply);
			if (reply[0] === 254 && reply.length > 1) {
				const change = new Reader(reply);
				change.at = 1;
				method = decoder$2.decode(change.toNull());
				nonce = join$1(change.rest().subarray(0, 20));
				if (!known()) throw new Error(`This database user signs in with "${method}", which Ease does not support. Create it with caching_sha2_password or mysql_native_password.`);
				await this.send(await prove());
			} else if (reply[0] === 1 && reply[1] === 4) {
				if (encrypted) await this.send(join$1(secret, /* @__PURE__ */ new Uint8Array(1)));
				else {
					await this.send(Uint8Array.of(2));
					const answer = await this.receive();
					if (answer[0] === 255) throw MyClient.error(answer);
					const key = Uint8Array.from(atob(decoder$2.decode(answer.subarray(1)).replace(/-----[^-]+-----|\s/g, "")), (char) => char.charCodeAt(0));
					const rsa = await crypto.subtle.importKey("spki", key, {
						name: "RSA-OAEP",
						hash: "SHA-1"
					}, false, ["encrypt"]);
					await this.send(new Uint8Array(await crypto.subtle.encrypt("RSA-OAEP", rsa, xor(join$1(secret, /* @__PURE__ */ new Uint8Array(1)), nonce))));
				}
			} else if (reply[0] !== 1) throw new Error("The server did not reply like a MySQL database.");
		}
	}
	/** Runs one statement. `found` counts the rows an update matched. */
	async run(sql) {
		if (this.broken) throw new Error("The database connection was lost.");
		try {
			this.sequence = 0;
			await this.send(join$1(Uint8Array.of(3), encoder$3.encode(sql)));
			const head = await this.receive();
			if (head[0] === 255) throw MyClient.error(head);
			const reader = new Reader(head);
			if (head[0] === 0) {
				reader.at = 1;
				return {
					rows: [],
					found: reader.size() ?? 0
				};
			}
			const count = reader.size();
			if (count === null) throw new Error("The database sent an unexpected request.");
			const names = [];
			for (let i = 0; i < count; i++) {
				const column = new Reader(await this.receive());
				for (let skip = 0; skip < 4; skip++) column.text();
				names.push(column.text());
			}
			await this.receive();
			const rows = [];
			for (;;) {
				const body = await this.receive();
				if (body[0] === 255) throw MyClient.error(body);
				if (body[0] === 254 && body.length < 9) return {
					rows,
					found: rows.length
				};
				const values = new Reader(body);
				const row = {};
				for (const name of names) row[name] = values.text();
				rows.push(row);
			}
		} catch (error) {
			if (!(error instanceof DatabaseError)) this.broken = true;
			throw error;
		}
	}
	async query(sql) {
		return (await this.run(sql)).rows;
	}
	async transaction(work) {
		await this.query("START TRANSACTION");
		try {
			const result = await work();
			await this.query("COMMIT");
			return result;
		} catch (error) {
			if (!this.broken) await this.query("ROLLBACK").catch(() => void 0);
			throw error;
		}
	}
	async close() {
		this.sequence = 0;
		if (!this.broken) await this.send(Uint8Array.of(1)).catch(() => void 0);
		this.broken = true;
		await this.socket.close().catch(() => void 0);
	}
};
// src/net/pg.ts
var encoder$2 = new TextEncoder();
var decoder$1 = new TextDecoder();
var MAX_MESSAGE = 268435456;
var base64$1 = (bytes) => btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""));
var unbase64 = (text) => Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
function join(parts) {
	const result = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
	let offset = 0;
	for (const part of parts) {
		result.set(part, offset);
		offset += part.length;
	}
	return result;
}
function int32(value) {
	const out = /* @__PURE__ */ new Uint8Array(4);
	new DataView(out.buffer).setInt32(0, value);
	return out;
}
function int16(value) {
	const out = /* @__PURE__ */ new Uint8Array(2);
	new DataView(out.buffer).setUint16(0, value);
	return out;
}
function text(value) {
	if (value.includes("\0")) throw new Error("Text cannot contain a null character.");
	return encoder$2.encode(value + "\0");
}
function message(type, ...parts) {
	const body = join(parts);
	return join([
		encoder$2.encode(type),
		int32(body.length + 4),
		body
	]);
}
async function hmac(key, data) {
	const imported = await crypto.subtle.importKey("raw", key, {
		name: "HMAC",
		hash: "SHA-256"
	}, false, ["sign"]);
	return new Uint8Array(await crypto.subtle.sign("HMAC", imported, encoder$2.encode(data)));
}
var Scram = class {
	nonce = base64$1(crypto.getRandomValues(/* @__PURE__ */ new Uint8Array(18)));
	signature = "";
	first() {
		return `n,,n=,r=${this.nonce}`;
	}
	async reply(password, challenge) {
		const fields = new Map(challenge.split(",").map((part) => [part[0], part.slice(2)]));
		const nonce = fields.get("r") ?? "";
		const iterations = Number(fields.get("i"));
		if (!nonce.startsWith(this.nonce) || nonce === this.nonce || !(iterations >= 4096 && iterations <= 1e7)) throw new Error("The database sent an invalid sign-in challenge.");
		const secret = await crypto.subtle.importKey("raw", encoder$2.encode(password.normalize("NFKC")), "PBKDF2", false, ["deriveBits"]);
		const salted = new Uint8Array(await crypto.subtle.deriveBits({
			name: "PBKDF2",
			hash: "SHA-256",
			salt: unbase64(fields.get("s") ?? ""),
			iterations
		}, secret, 256));
		const clientKey = await hmac(salted, "Client Key");
		const storedKey = new Uint8Array(await crypto.subtle.digest("SHA-256", clientKey));
		const final = `c=biws,r=${nonce}`;
		const signed = `n=,r=${this.nonce},${challenge},${final}`;
		const proof = await hmac(storedKey, signed);
		for (let i = 0; i < proof.length; i++) proof[i] ^= clientKey[i];
		this.signature = base64$1(await hmac(await hmac(salted, "Server Key"), signed));
		return `${final},p=${base64$1(proof)}`;
	}
	/** Proves the server also knows the password. */
	verify(final) {
		if (!this.signature || final !== `v=${this.signature}`) throw new Error("The database could not prove its identity.");
	}
};
var PgClient = class PgClient {
	chunks = [];
	buffered = 0;
	broken = false;
	socket;
	constructor(socket) {
		this.socket = socket;
	}
	static async open(connect, login) {
		const client = new PgClient(await connect(login));
		try {
			await client.signIn(login);
			return client;
		} catch (error) {
			await client.close();
			throw error;
		}
	}
	async take(size) {
		while (this.buffered < size) {
			const chunk = await this.socket.read();
			if (!chunk) {
				this.broken = true;
				throw new Error("The database closed the connection.");
			}
			this.chunks.push(chunk);
			this.buffered += chunk.length;
		}
		const all = this.chunks.length === 1 ? this.chunks[0] : join(this.chunks);
		this.chunks = [all.subarray(size)];
		this.buffered -= size;
		return all.subarray(0, size);
	}
	async receive() {
		const head = await this.take(5);
		const type = String.fromCharCode(head[0]);
		const size = new DataView(head.buffer, head.byteOffset).getInt32(1);
		if (size < 4 || size > MAX_MESSAGE) {
			this.broken = true;
			throw new Error("The server did not reply like a PostgreSQL database.");
		}
		return {
			type,
			body: await this.take(size - 4)
		};
	}
	static error(body) {
		const fields = new Map(decoder$1.decode(body).split("\0").filter(Boolean).map((part) => [part[0], part.slice(1)]));
		return new DatabaseError(fields.get("M") ?? "Database error.", fields.get("C") ?? "");
	}
	async signIn(login) {
		const options = [
			"user",
			login.user,
			"database",
			login.database,
			"client_encoding",
			"UTF8",
			"application_name",
			"ease-service"
		];
		const startup = join([
			int32(196608),
			...options.map(text),
			/* @__PURE__ */ new Uint8Array(1)
		]);
		await this.socket.write(join([int32(startup.length + 4), startup]));
		const scram = new Scram();
		let verified = false;
		for (;;) {
			const { type, body } = await this.receive();
			if (type === "E") throw PgClient.error(body);
			if (type === "Z") return;
			if (type !== "R") continue;
			const method = new DataView(body.buffer, body.byteOffset).getInt32(0);
			const data = decoder$1.decode(body.subarray(4));
			if (method === 0) {
				if (!verified && (login.tls !== "off" || !isPrivateHost(login.host))) throw new Error("This database does not check passwords. Turn on SCRAM authentication.");
			} else if (method === 10) {
				if (!data.split("\0").includes("SCRAM-SHA-256")) throw new Error("This database uses an unsupported sign-in method.");
				const first = encoder$2.encode(scram.first());
				await this.socket.write(message("p", text("SCRAM-SHA-256"), int32(first.length), first));
			} else if (method === 11) await this.socket.write(message("p", encoder$2.encode(await scram.reply(login.password, data))));
			else if (method === 12) {
				scram.verify(data);
				verified = true;
			} else throw new Error("Turn on SCRAM-SHA-256 passwords for this database user.");
		}
	}
	/** Runs one statement. An error inside a transaction leaves it aborted until ROLLBACK. */
	async query(sql, params = []) {
		if (this.broken) throw new Error("The database connection was lost.");
		const values = params.map((value) => {
			if (value === null) return int32(-1);
			const bytes = encoder$2.encode(value);
			return join([int32(bytes.length), bytes]);
		});
		try {
			await this.socket.write(join([
				message("P", text(""), text(sql), int16(0)),
				message("B", text(""), text(""), int16(0), int16(params.length), ...values, int16(0)),
				message("D", encoder$2.encode("P"), text("")),
				message("E", text(""), int32(0)),
				message("S")
			]));
			let names = [];
			let failure;
			const rows = [];
			for (;;) {
				const { type, body } = await this.receive();
				const view = new DataView(body.buffer, body.byteOffset, body.length);
				if (type === "Z") {
					if (failure) throw failure;
					return rows;
				}
				if (type === "E") failure = PgClient.error(body);
				else if (type === "T") {
					names = [];
					for (let count = view.getUint16(0), at = 2; count > 0; count--) {
						const end = body.indexOf(0, at);
						names.push(decoder$1.decode(body.subarray(at, end)));
						at = end + 19;
					}
				} else if (type === "D") {
					const row = {};
					let at = 2;
					for (const name of names) {
						const size = view.getInt32(at);
						at += 4;
						row[name] = size < 0 ? null : decoder$1.decode(body.subarray(at, at + size));
						if (size > 0) at += size;
					}
					rows.push(row);
				}
			}
		} catch (error) {
			if (!(error instanceof DatabaseError)) this.broken = true;
			throw error;
		}
	}
	async transaction(work) {
		await this.query("BEGIN");
		try {
			const result = await work();
			await this.query("COMMIT");
			return result;
		} catch (error) {
			if (!this.broken) await this.query("ROLLBACK").catch(() => void 0);
			throw error;
		}
	}
	async close() {
		if (!this.broken) await this.socket.write(message("X")).catch(() => void 0);
		this.broken = true;
		await this.socket.close().catch(() => void 0);
	}
};
var KINDS$1 = {
	postgres: ["PostgreSQL", "5432"],
	mysql: ["MySQL or MariaDB", "3306"]
};
var TLS = {
	verify: "On, certificate checked",
	encrypt: "On, not checked",
	off: "Off, own network only"
};
/** Something the person can act on. stop: trying again will not help. gone: this device has no place in the shared data any more. */
var SyncError = class extends UserError {
	stop;
	gone;
	constructor(message, stop = false, gone = false) {
		super(message);
		this.stop = stop;
		this.gone = gone;
	}
};
var renderMark = / \[render:([a-f0-9]{24})\]$/;
var deviceLabel = (name) => name.replace(renderMark, "");
/** Text that any character set of the server keeps as it is. */
var ascii = (value) => JSON.stringify(value).replace(/[\u007f-\uffff]/g, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`);
var DDL = (mysql) => [
	"CREATE TABLE IF NOT EXISTS ease_sync_meta (id INTEGER NOT NULL PRIMARY KEY, workspace VARCHAR(40) NOT NULL, seq BIGINT NOT NULL, devices INTEGER NOT NULL, protocol INTEGER NOT NULL)",
	"CREATE TABLE IF NOT EXISTS ease_sync_devices (num INTEGER NOT NULL PRIMARY KEY, token VARCHAR(64) NOT NULL, name VARCHAR(400) NOT NULL, last_op BIGINT NOT NULL, last_seen VARCHAR(19) NOT NULL, removed INTEGER NOT NULL)",
	`CREATE TABLE IF NOT EXISTS ease_sync_rows (tbl VARCHAR(40) NOT NULL, id VARCHAR(190) NOT NULL, seq BIGINT NOT NULL, gone INTEGER NOT NULL, by_num INTEGER NOT NULL, data ${mysql ? "LONGTEXT" : "TEXT"} NOT NULL, PRIMARY KEY (tbl, id)${mysql ? ", KEY ix_ease_sync_seq (seq)" : ""})`
].map((sql) => mysql ? `${sql} ENGINE=InnoDB DEFAULT CHARSET=ascii COLLATE=ascii_bin` : sql);
var UNREACHABLE = "The shared database cannot be reached. Check the internet or network connection. Your work is saved on this device.";
/** Turns an error of the server or the connection into something a shop owner can act on. */
function explain(error, login) {
	if (error instanceof SyncError) return error;
	const [code, text] = [String(error.code ?? ""), error.message ?? String(error)];
	if (/ALTNAME|tls-name/.test(code)) return new SyncError(`The server's certificate was not made for the address “${login.host}”. Use the address written in the certificate, or set encryption to “On, not checked” if this is your own server.`, true);
	if (code === "tls" || /CERT|SELF_SIGNED|UNABLE_TO|ERR_SSL|ERR_TLS/.test(code)) return new SyncError("The server's certificate could not be verified. Paste your provider's CA certificate, or set encryption to “On, not checked” if this is your own server.", true);
	if (code === "no-tls" || /does not offer an encrypted/.test(text)) return new SyncError("This server does not offer encryption. Set encryption to “Off” only if it is on your own network.", true);
	if (error instanceof DatabaseError) {
		if ([
			"28P01",
			"28000",
			"1045",
			"1698"
		].includes(code)) return /no pg_hba.conf entry/.test(text) ? new SyncError("This server does not allow a connection from here in this way. Try another encryption setting, or ask your provider to allow this network.", true) : new SyncError("The database refused this user name or password.", true);
		if (["3D000", "1049"].includes(code)) return new SyncError(`There is no database called “${login.database}” on that server. Create it first.`, true);
		if ([
			"42501",
			"1044",
			"1142"
		].includes(code)) return new SyncError("This database user may not create or change tables. Give it full rights on this database.", true);
		if (["23505", "1062"].includes(code)) return new SyncError("Another device changed this database at the same moment. Check again.");
		if ([
			"55P03",
			"40P01",
			"40001",
			"53300",
			"1040",
			"1205",
			"1213"
		].includes(code)) return new SyncError("The shared database is busy. Your work is saved on this device and the app tries again by itself.");
		if (code === "3159" || /insecure transport/i.test(text)) return new SyncError("This server only accepts encrypted connections. Set encryption to one of the “On” choices.", true);
		if (/^57P|^25P0/.test(code)) return new SyncError(UNREACHABLE);
		return new SyncError(`The shared database reported a problem: ${text}`.slice(0, 400));
	}
	if (/does not support|did not reply like|SCRAM|does not check passwords|prove its identity|unsupported sign-in/.test(text)) return new SyncError(text, true);
	return new SyncError(UNREACHABLE);
}
var Remote = class Remote {
	client = null;
	connect;
	login;
	constructor(connect, login) {
		this.connect = connect;
		this.login = login;
	}
	get isOpen() {
		return this.client !== null;
	}
	get mysql() {
		return this.login.kind === "mysql";
	}
	async open() {
		const { kind, host, port, database, user, password, tls, ca } = this.login;
		const login = {
			engine: kind,
			host,
			port: Number(port),
			database,
			user,
			password,
			tls,
			ca: ca || void 0,
			timeout: 6e4
		};
		try {
			if (kind === "mysql") {
				const my = await MyClient.open(this.connect, login);
				this.client = {
					query: (sql, params) => {
						let at = 0;
						return my.query(sql.replace(/\?/g, () => literal(params[at++])));
					},
					close: () => my.close()
				};
				for (const sql of ["SET SESSION wait_timeout=600", "SET SESSION innodb_lock_wait_timeout=30"]) await this.run(sql);
			} else {
				const pg = await PgClient.open(this.connect, login);
				this.client = {
					query: (sql, params) => {
						let at = 0;
						return pg.query(sql.replace(/\?/g, () => `$${++at}`), params.map((value) => value === null ? null : String(value)));
					},
					close: () => pg.close()
				};
				for (const sql of ["SET lock_timeout='30s'", "SET idle_in_transaction_session_timeout='30s'"]) await this.run(sql);
			}
			return this;
		} catch (error) {
			await this.close();
			throw explain(error, this.login);
		}
	}
	async close() {
		const client = this.client;
		this.client = null;
		await client?.close().catch(() => void 0);
	}
	run(sql, params = []) {
		if (!this.client) throw new SyncError(UNREACHABLE);
		return this.client.query(sql, params);
	}
	async one(sql, params = []) {
		return (await this.run(sql, params))[0];
	}
	async prepareWebSessions() {
		const suffix = this.mysql ? " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4" : "";
		await this.run(`CREATE TABLE IF NOT EXISTS ease_web_sessions (
      site VARCHAR(64) NOT NULL, token VARCHAR(64) NOT NULL, user_id BIGINT NOT NULL, fingerprint VARCHAR(64) NOT NULL,
      device VARCHAR(320) NOT NULL, ip VARCHAR(80) NOT NULL, created_at VARCHAR(25) NOT NULL, last_seen VARCHAR(25) NOT NULL,
      expires BIGINT NOT NULL, PRIMARY KEY (site, token))${suffix}`);
	}
	async webSessions(site, now) {
		await this.run("DELETE FROM ease_web_sessions WHERE site=? AND expires<=?", [site, now]);
		return (await this.run("SELECT token,user_id,fingerprint,device,ip,created_at,last_seen,expires FROM ease_web_sessions WHERE site=?", [site])).map((row) => ({
			token: row.token,
			user_id: Number(row.user_id),
			fingerprint: row.fingerprint,
			device: row.device,
			ip: row.ip,
			created_at: row.created_at,
			last_seen: row.last_seen,
			expires: Number(row.expires)
		}));
	}
	async saveWebSessions(site, rows) {
		await this.tx(async () => {
			for (const { token, session } of rows) {
				await this.run("DELETE FROM ease_web_sessions WHERE site=? AND token=?", [site, token]);
				if (session) await this.run(`INSERT INTO ease_web_sessions
          (site,token,user_id,fingerprint,device,ip,created_at,last_seen,expires) VALUES (?,?,?,?,?,?,?,?,?)`, [
					site,
					token,
					session.user_id,
					session.fingerprint,
					session.device,
					session.ip,
					session.created_at,
					session.last_seen,
					session.expires
				]);
			}
		});
	}
	/** All or nothing on the server. Any failure also closes the connection, so the next try starts clean. */
	async tx(work) {
		try {
			await this.run(this.mysql ? "START TRANSACTION" : "BEGIN");
			const result = await work();
			await this.run("COMMIT");
			return result;
		} catch (error) {
			if (this.client) await this.run("ROLLBACK").catch(() => void 0);
			await this.close();
			throw explain(error, this.login);
		}
	}
	async prepare() {
		await this.tx(async () => {
			if (!this.mysql) await this.run("SELECT pg_advisory_xact_lock(20261228)");
			for (const sql of DDL(this.mysql)) await this.run(sql);
			if (!this.mysql) await this.run("CREATE INDEX IF NOT EXISTS ix_ease_sync_seq ON ease_sync_rows (seq)");
		});
	}
	/** Null for a database without a workspace, otherwise what is known about it. */
	async look(prepare = true) {
		if (prepare) await this.prepare();
		return this.tx(async () => {
			const meta = await this.one("SELECT workspace FROM ease_sync_meta WHERE id=1");
			if (!meta) return null;
			const company = await this.one("SELECT data FROM ease_sync_rows WHERE tbl='settings' AND id=? AND gone=0", [ascii(["company"])]);
			return {
				workspace: meta.workspace,
				company: company ? JSON.parse(company.data).value : "",
				records: Number((await this.one("SELECT COUNT(*) AS n FROM ease_sync_rows WHERE gone=0")).n),
				devices: await this.list()
			};
		});
	}
	async list(own) {
		const rows = await this.run("SELECT num,name,last_seen,removed FROM ease_sync_devices ORDER BY num");
		const devices = [];
		const services = /* @__PURE__ */ new Map();
		for (const row of rows) {
			const raw = String(JSON.parse(row.name));
			const device = {
				num: Number(row.num),
				name: deviceLabel(raw),
				last_seen: row.last_seen,
				removed: row.removed !== "0"
			};
			const service = renderMark.exec(raw)?.[1];
			if (!service) devices.push(device);
			else {
				const previous = services.get(service);
				if (!previous || previous.num !== own || previous.removed) services.set(service, device);
			}
		}
		return [...devices, ...services.values()].sort((a, b) => a.num - b.num);
	}
	devices(own) {
		return this.tx(() => this.list(own));
	}
	/** A quick look whether there is news. Null when this device is no longer welcome; exchange() then says why. */
	async head(num, token) {
		try {
			const row = await this.one("SELECT m.workspace,m.seq FROM ease_sync_meta m JOIN ease_sync_devices d ON d.num=? AND d.token=? AND d.removed=0 WHERE m.id=1", [num, token]);
			return row ? {
				workspace: row.workspace,
				seq: Number(row.seq)
			} : null;
		} catch (error) {
			await this.close();
			throw explain(error, this.login);
		}
	}
	async seen(num, when) {
		await this.tx(() => this.run("UPDATE ease_sync_devices SET last_seen=? WHERE num=?", [when, num]));
	}
	/** Seconds that this device's clock is behind the server's (negative: ahead). */
	async clock() {
		const start = Date.now();
		const there = Number((await this.one(this.mysql ? "SELECT UNIX_TIMESTAMP(NOW(6)) AS t" : "SELECT EXTRACT(EPOCH FROM clock_timestamp()) AS t")).t);
		return Math.round(there - (start + Date.now()) / 2e3);
	}
	/** For the device itself. Its number may belong to another one by now, if the database was replaced. */
	async leave(num, token) {
		await this.tx(() => this.run("UPDATE ease_sync_devices SET removed=1 WHERE num=? AND token=?", [num, token]));
	}
	async remove(num, own) {
		await this.tx(async () => {
			const row = await this.one("SELECT name FROM ease_sync_devices WHERE num=?", [num]);
			const service = row && renderMark.exec(String(JSON.parse(row.name)))?.[1];
			if (!service) {
				await this.run("UPDATE ease_sync_devices SET removed=1 WHERE num=?", [num]);
				return;
			}
			if (own) {
				const mine = await this.one("SELECT name FROM ease_sync_devices WHERE num=?", [own]);
				if (mine && renderMark.exec(String(JSON.parse(mine.name)))?.[1] === service) throw new SyncError("Use Disconnect to remove this device.");
			}
			await this.run("UPDATE ease_sync_devices SET removed=1 WHERE name LIKE ?", [`% [render:${service}]"`]);
		});
	}
	/** Fills the database from one device, in one step. */
	async create(records, num, name, when, replace) {
		const [workspace, token] = [hex(random(16)), hex(random(24))];
		return this.tx(async () => {
			const there = await this.one("SELECT workspace FROM ease_sync_meta WHERE id=1 FOR UPDATE");
			if (there && !replace) throw new SyncError("Another device has just set up this database. Check again, then join it.");
			if (!there) await this.run("INSERT INTO ease_sync_meta VALUES(?,?,?,?,?)", [
				1,
				workspace,
				0,
				num,
				1
			]);
			for (const table of ["ease_sync_rows", "ease_sync_devices"]) await this.run(`DELETE FROM ${table}`);
			const seq = await this.put(records, 0, num);
			await this.run("INSERT INTO ease_sync_devices VALUES(?,?,?,?,?,?)", [
				num,
				token,
				ascii(name),
				0,
				when,
				0
			]);
			await this.run("UPDATE ease_sync_meta SET workspace=?,seq=?,devices=?,protocol=? WHERE id=1", [
				workspace,
				seq,
				num,
				1
			]);
			return {
				workspace,
				token,
				seq
			};
		});
	}
	/** Adds a device. Its number is never used again, even after it leaves. */
	async register(name, when) {
		const token = hex(random(24));
		return this.tx(async () => {
			const meta = await this.one("SELECT workspace,devices,protocol FROM ease_sync_meta WHERE id=1 FOR UPDATE");
			if (!meta) throw new SyncError("This database has no shop in it yet. Set it up on your first device, under Settings, Shared database. Then connect this one.", true);
			Remote.speak(meta);
			const num = Number(meta.devices) + 1;
			await this.run("UPDATE ease_sync_meta SET devices=? WHERE id=1", [num]);
			await this.run("INSERT INTO ease_sync_devices VALUES(?,?,?,?,?,?)", [
				num,
				token,
				ascii(name),
				0,
				when,
				0
			]);
			return {
				workspace: meta.workspace,
				num,
				token
			};
		});
	}
	static speak(meta) {
		if (Number(meta.protocol) > 1) throw new SyncError("Another device uses a newer version of this app. Update this device to keep syncing.", true);
	}
	/** Sends this device's changes and fetches everyone's, in one step. merge returns the records to store, and notes about clashes. */
	async exchange(workspace, num, token, ops, cursor, merge) {
		return this.tx(async () => {
			const meta = await this.one("SELECT workspace,seq,protocol FROM ease_sync_meta WHERE id=1 FOR UPDATE");
			if (!meta || meta.workspace !== workspace) throw new SyncError("The shared database was replaced from another device. Your data here is still intact. To continue, choose Disconnect and then join again.", true, true);
			Remote.speak(meta);
			const me = await this.one("SELECT token,last_op,removed FROM ease_sync_devices WHERE num=?", [num]);
			if (!me || me.token !== token || me.removed !== "0") throw new SyncError("This device was removed from the shared database. Your data here is still intact. To continue, choose Disconnect and then join again.", true, true);
			let [seq, lastOp, notes] = [
				Number(meta.seq),
				Number(me.last_op),
				[]
			];
			const fresh = ops.filter((op) => op.n > lastOp);
			if (fresh.length) {
				const merged = await merge((tbl, keys) => this.current(tbl, keys), fresh);
				notes = merged.notes;
				seq = await this.put(merged.changed, seq, num);
				lastOp = fresh.at(-1).n;
				await this.run("UPDATE ease_sync_meta SET seq=? WHERE id=1", [seq]);
				await this.run("UPDATE ease_sync_devices SET last_op=? WHERE num=?", [lastOp, num]);
			}
			return {
				news: (await this.run("SELECT tbl,id,gone,data,by_num FROM ease_sync_rows WHERE seq>? ORDER BY seq", [cursor])).map((row) => ({
					tbl: row.tbl,
					key: row.id,
					gone: Number(row.gone),
					data: row.data,
					by: Number(row.by_num)
				})),
				lastOp,
				seq,
				notes
			};
		});
	}
	async current(tbl, keys) {
		const out = /* @__PURE__ */ new Map();
		for (let at = 0; at < keys.length; at += 300) {
			const part = keys.slice(at, at + 300);
			for (const row of await this.run(`SELECT id,gone,data FROM ease_sync_rows WHERE tbl=? AND id IN (${part.map(() => "?").join()})`, [tbl, ...part])) out.set(row.id, [Number(row.gone), JSON.parse(row.data)]);
		}
		return out;
	}
	async put(records, seq, num) {
		const tail = this.mysql ? " ON DUPLICATE KEY UPDATE seq=VALUES(seq),gone=VALUES(gone),by_num=VALUES(by_num),data=VALUES(data)" : " ON CONFLICT (tbl,id) DO UPDATE SET seq=excluded.seq,gone=excluded.gone,by_num=excluded.by_num,data=excluded.data";
		let [batch, size] = [[], 0];
		const send = async () => {
			if (batch.length) await this.run(`INSERT INTO ease_sync_rows(tbl,id,seq,gone,by_num,data) VALUES ${batch.map(() => "(?,?,?,?,?,?)").join()}${tail}`, batch.flat());
			[batch, size] = [[], 0];
		};
		for (const [tbl, key, gone, data] of records) {
			batch.push([
				tbl,
				key,
				++seq,
				gone,
				num,
				data
			]);
			size += data.length;
			if (batch.length >= 300 || size > 5e5) await send();
		}
		await send();
		return seq;
	}
};
var CODE = "EASEDB.";
var PARTS = [
	"kind",
	"host",
	"port",
	"database",
	"user",
	"password",
	"tls",
	"ca"
];
var pack = (text) => btoa(Array.from(new TextEncoder().encode(text), (byte) => String.fromCharCode(byte)).join("")).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
var unpack = (text) => new TextDecoder().decode(Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (char) => char.charCodeAt(0)));
/** The whole login as one line, to scan or paste on the next device. `invite` lets a new colleague choose a password there. */
var joinCode = (login, invite = "") => CODE + pack(JSON.stringify(PARTS.map((part) => String(login[part])))) + (invite && `~${invite}`);
function readJoinCode(text) {
	const line = text.replace(/\s/g, "");
	if (!line.startsWith(CODE)) return null;
	try {
		const [code, invite = ""] = line.slice(7).split("~");
		const values = JSON.parse(unpack(code));
		if (!Array.isArray(values) || values.length !== PARTS.length || !values.every((value) => typeof value === "string")) throw new Error();
		return {
			login: cleanLogin(Object.fromEntries(PARTS.map((part, i) => [part, values[i]]))),
			invite
		};
	} catch {
		throw new UserError("This is not a complete join code. Copy or scan it again.");
	}
}
/** Checks what was typed into the connection form. `address` is a provider's connection string such as postgres://user:password@host/name. */
function cleanLogin(form) {
	const get = (key) => String(form[key] ?? "").trim();
	let login = {
		kind: get("kind"),
		host: get("host"),
		port: get("port"),
		database: get("database"),
		user: get("user"),
		password: String(form.password ?? ""),
		tls: get("tls") || "verify",
		ca: get("ca")
	};
	if (get("address")) {
		const found = readAddress(get("address"));
		if (!found) throw new UserError("That connection string could not be read. It should start with postgres:// or mysql://.");
		login = {
			...login,
			kind: found.engine,
			host: found.host,
			port: found.port,
			database: found.database,
			user: found.user,
			password: found.password || login.password,
			...found.tls === "off" ? { tls: "off" } : {}
		};
	}
	if (!Object.hasOwn(KINDS$1, login.kind) || !Object.hasOwn(TLS, login.tls)) throw new UserError("Choose the kind of database.");
	login.port ||= KINDS$1[login.kind][1];
	if (!/^\d{1,5}$/.test(login.port) || !Number(login.port) || Number(login.port) > 65535) throw new UserError("The port must be a number, usually 5432 for PostgreSQL or 3306 for MySQL.");
	for (const [key, label] of [
		["host", "server address"],
		["database", "database name"],
		["user", "user name"]
	]) if (!login[key]) throw new UserError(`Enter the ${label}.`);
	return login;
}
var isLocal = (host) => [
	"localhost",
	"127.0.0.1",
	"::1"
].includes(host.toLowerCase());
// src/core/sync.ts
var ID = ["id"];
var TABLES = {
	settings: ["key"],
	users: ID,
	user_groups_def: ID,
	group_permissions: ["group_id", "perm"],
	group_members: ["group_id", "user_id"],
	user_permissions: ["user_id", "perm"],
	user_places: ["user_id", "place_id"],
	category_thresholds: ["category"],
	products: ID,
	asset_kinds: ["key"],
	customers: ID,
	customer_call_logs: ID,
	assets: ID,
	services: ID,
	service_jobs: ID,
	job_printers: ID,
	estimates: ID,
	part_orders: ID,
	reminders: ID,
	sales: ID,
	sale_items: ID,
	challans: ID,
	challan_items: ID,
	cashbook: ID,
	cashbook_inventory_items: ID,
	cheques: ID,
	places: ID,
	holidays: ["day"],
	attendance: ID,
	pay_entries: ID,
	payslips: ID,
	inventory_import_log: ID,
	activity_log: ID,
	invites: ["token"]
};
var NOT_OWN = `key NOT IN (${[
	"sharing",
	"auto_backup",
	"backup_keep",
	"smtp_host",
	"smtp_port",
	"smtp_user",
	"smtp_pass",
	"smtp_to",
	"email_backup",
	"email_last",
	"groups_ready",
	"remind_email",
	"remind_email_last",
	"tunnel"
].map((key) => `'${key}'`).join()})`;
/** Numbers that are added up, so that two sales on two devices both count. */
var COUNTED$1 = {
	products: [
		"godown_qty",
		"office_qty",
		"quantity",
		"version"
	],
	challan_items: ["quantity"],
	service_jobs: ["version"],
	customers: ["version"]
};
/** Lines that took goods out of stock, and the column that says how many. A part that arrived went the other way, so its number is below zero. */
var STOCK_LINES = {
	sale_items: "quantity",
	challan_items: "quantity",
	cashbook_inventory_items: "qty_used",
	estimates: "taken",
	part_orders: "taken"
};
/** What must stay unique, and what to do when two devices used the same value while apart. */
var UNIQUE = {
	users: [["username"], "rename"],
	user_groups_def: [["name"], "rename"],
	services: [["name"], "rename"],
	service_jobs: [["job_number"], "rename"],
	challans: [["challan_number"], "rename"],
	attendance: [["user_id", "work_date"], "merge"],
	payslips: [["user_id", "month"], "merge"],
	assets: [["serial_key"], "merge"]
};
/** Columns that point to a record which such a merge can remove. */
var POINTERS = { assets: [["job_printers", "asset_id"], ["reminders", "asset_id"]] };
var NAMES = {
	service_jobs: ["Job", "job_number"],
	products: ["Product", "item_name"],
	customers: ["Contact", "name"],
	users: ["User", "username"],
	user_groups_def: ["Group", "name"],
	services: ["Service", "name"],
	challans: ["Challan", "challan_number"],
	sales: ["Sale", "customer_name"],
	challan_items: ["Challan item", "item_name"],
	sale_items: ["Sale item", "item_name"],
	cashbook: ["Cashbook entry", "description"],
	cheques: ["Cheque", "cheque_number"],
	attendance: ["Attendance", "username"],
	job_printers: ["Item on a job", "printer_model"],
	estimates: ["Estimate line", "item_description"],
	part_orders: ["Part to order", "name"],
	settings: ["Setting", "key"],
	category_thresholds: ["Low-stock limit", "category"],
	assets: ["Device", "serial"],
	asset_kinds: ["Kind of item", "name"],
	reminders: ["Reminder", "title"],
	places: ["Location", "name"],
	holidays: ["Holiday", "day"],
	pay_entries: ["Pay entry", "note"],
	payslips: ["Payslip", "month"],
	user_permissions: ["Permission", "perm"]
};
var NOT_WORTH_TELLING = [
	"serial_key",
	"asset_id",
	"taken",
	"sent_count",
	"last_sent",
	"last_channel",
	"updated_at",
	"version",
	"sort_order",
	"printer_index",
	"quantity",
	"actual_completion",
	"closed_at",
	"is_admin",
	"theme",
	"accent"
];
var stateOf = (db, key) => db.value("SELECT value FROM sync_state WHERE key=?", [key]);
async function put$1(db, values) {
	for (const [key, value] of Object.entries(values)) await db.run("INSERT INTO sync_state VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [key, String(value)]);
}
/** The same text on every device, whatever the database does with letters. */
function keyOf(values) {
	const text = ascii(values);
	return text.length > 180 ? `#${hex(sha256(new TextEncoder().encode(text)))}` : text;
}
var same = (a, b) => (a ?? null) === (b ?? null);
var where = (tbl) => TABLES[tbl].map((column) => `${column}=?`).join(" AND ");
var fetchRow = (db, tbl, pk) => db.one(`SELECT * FROM ${tbl} WHERE ${where(tbl)}`, pk);
/** Column defaults, for records that come from a device with an older version of the app. */
async function defaults(db, tbl) {
	const out = {};
	for (const column of await db.all(`PRAGMA table_info(${tbl})`)) out[column.name] = await db.value(`SELECT ${column.dflt_value ?? "NULL"}`);
	return out;
}
/** One all-or-nothing step on this device. quiet: these changes came from the server, so do not send them back. Links are checked by mendLinks instead. */
function local(db, work, quiet = false) {
	return db.hold(async () => {
		if (quiet) await db.run("PRAGMA foreign_keys=OFF");
		try {
			return await db.tx(async () => {
				if (quiet) await put$1(db, { quiet: 1 });
				const result = await work();
				if (quiet) await db.run("DELETE FROM sync_state WHERE key='quiet'");
				return result;
			});
		} finally {
			if (quiet) await db.run("PRAGMA foreign_keys=ON");
		}
	});
}
async function watch(db) {
	await unwatch(db);
	const loud = "(SELECT value FROM sync_state WHERE key='quiet') IS NULL";
	for (const [tbl, pk] of Object.entries(TABLES)) {
		const mark = (side) => {
			const keys = `json_array(${pk.map((column) => `${side}.${column}`).join()})`;
			return `INSERT INTO sync_dirty SELECT '${tbl}',${keys} WHERE NOT EXISTS (SELECT 1 FROM sync_dirty WHERE tbl='${tbl}' AND pk=${keys});`;
		};
		const when = (side) => loud + (tbl === "settings" ? ` AND ${side}.${NOT_OWN}` : "");
		await db.later(`CREATE TRIGGER sync_${tbl}_insert AFTER INSERT ON ${tbl} WHEN ${when("NEW")} BEGIN ${mark("NEW")} END`);
		await db.later(`CREATE TRIGGER sync_${tbl}_update AFTER UPDATE ON ${tbl} WHEN ${when("NEW")} BEGIN ${mark("OLD")} ${mark("NEW")} END`);
		await db.later(`CREATE TRIGGER sync_${tbl}_delete AFTER DELETE ON ${tbl} WHEN ${when("OLD")} BEGIN ${mark("OLD")} END`);
		if (pk === ID) await db.later(`CREATE TRIGGER sync_${tbl}_number AFTER INSERT ON ${tbl} WHEN ${loud} AND NEW.id IS NOT (SELECT last FROM sync_ids WHERE tbl='${tbl}') BEGIN SELECT RAISE(ABORT,'record id was not handed out by db.add'); END`);
	}
}
/** After an update of the app there may be tables that this device did not share before. The others may have filled them already, so everything is fetched once more. */
async function catchUp(db) {
	const watched = new Set((await db.all("SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'sync\\_%\\_insert' ESCAPE '\\'")).map((row) => row.name));
	const missed = Object.keys(TABLES).filter((tbl) => !watched.has(`sync_${tbl}_insert`));
	if (!missed.length) return;
	for (const tbl of missed) await db.run(`INSERT OR IGNORE INTO sync_dirty SELECT '${tbl}', json_array(${TABLES[tbl].join()}) FROM ${tbl}`);
	await watch(db);
	await put$1(db, { cursor: 0 });
}
async function unwatch(db) {
	for (const { name } of await db.all("SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'sync\\_%' ESCAPE '\\'")) await db.later(`DROP TRIGGER ${name}`);
}
/** Hands out ids from this device's own range from now on. */
async function useBlock(db, block) {
	await put$1(db, { block });
	const low = block * BLOCK;
	for (const [tbl, pk] of Object.entries(TABLES)) {
		if (pk !== ID) continue;
		const top = await db.value(`SELECT MAX(id) FROM ${tbl} WHERE id>? AND id<?`, [low, low + 1e9]) ?? low;
		const others = [await db.value("SELECT last FROM sync_ids WHERE tbl=?", [tbl]), await db.value("SELECT seq FROM sqlite_sequence WHERE name=?", [tbl])].filter((one) => one > low && one < low + 1e9);
		await db.run("INSERT INTO sync_ids VALUES(?,?) ON CONFLICT(tbl) DO UPDATE SET last=excluded.last", [tbl, Math.max(low, top, ...others)]);
	}
}
/** Applies one change to a record. Null means the record does not exist. */
function change(data, op) {
	if (op.gone) return null;
	if (op.new) return {
		...data,
		...op.set
	};
	if (!data) return null;
	const out = {
		...data,
		...op.set
	};
	for (const [column, step] of Object.entries(op.add ?? {})) out[column] = (out[column] || 0) + step;
	return out;
}
/** The record as the others will see it once everything collected so far has been sent. */
async function expected(db, tbl, key) {
	const row = await db.one("SELECT gone,data FROM sync_base WHERE tbl=? AND key=?", [tbl, key]);
	let data = row && !row.gone ? JSON.parse(row.data) : null;
	for (const { op } of await db.all("SELECT op FROM sync_ops WHERE tbl=? AND key=? ORDER BY n", [tbl, key])) data = change(data, JSON.parse(op));
	return data;
}
function difference(tbl, now, was, blank) {
	const op = {
		set: {},
		was: {},
		add: {}
	};
	for (const [column, value] of Object.entries(now)) {
		const old = column in was ? was[column] : blank[column] ?? null;
		if (same(value, old)) continue;
		if (COUNTED$1[tbl]?.includes(column)) op.add[column] = (value || 0) - (old || 0);
		else {
			op.set[column] = value;
			op.was[column] = old;
		}
	}
	const out = Object.fromEntries(Object.entries(op).filter(([, part]) => Object.keys(part).length));
	return Object.keys(out).length ? out : null;
}
async function collect(db) {
	const blanks = {};
	for (const { tbl, pk } of await db.all("SELECT tbl,pk FROM sync_dirty")) {
		const values = JSON.parse(pk);
		const key = keyOf(values);
		const [now, was] = [await fetchRow(db, tbl, values), await expected(db, tbl, key)];
		if (!now && !was) continue;
		const op = !now ? {
			gone: 1,
			...tbl in STOCK_LINES ? { was } : {}
		} : !was ? {
			new: 1,
			set: now
		} : difference(tbl, now, was, blanks[tbl] ??= await defaults(db, tbl));
		if (op) await db.run("INSERT INTO sync_ops(tbl,key,op) VALUES(?,?,?)", [
			tbl,
			key,
			ascii(op)
		]);
	}
	await db.run("DELETE FROM sync_dirty");
}
var label = (tbl, data) => {
	const [name, column] = NAMES[tbl] ?? [tbl.replaceAll("_", " "), ""];
	return `${name} ${data?.[column] || ""}`.trim();
};
/** Combines this device's changes with the shared records. Different fields both survive. For the same field the later sync wins, and a note says what was replaced. */
async function mergeOnServer(current, waiting) {
	const ops = waiting.map(({ tbl, key, op }) => ({
		tbl,
		key,
		op: JSON.parse(op)
	}));
	const [state, notes, changed, stock] = [
		/* @__PURE__ */ new Map(),
		[],
		/* @__PURE__ */ new Map(),
		/* @__PURE__ */ new Map()
	];
	const at = (tbl, key) => `${tbl}\n${key}`;
	const need = async (tbl, keys) => {
		const missing = [...new Set(keys)].filter((key) => !state.has(at(tbl, key)));
		const found = missing.length ? await current(tbl, missing) : /* @__PURE__ */ new Map();
		for (const key of missing) state.set(at(tbl, key), found.get(key) ?? [1, null]);
	};
	const set = (tbl, key, value) => {
		state.set(at(tbl, key), value);
		changed.set(at(tbl, key), [tbl, key]);
	};
	for (const tbl of new Set(ops.map((op) => op.tbl))) await need(tbl, ops.filter((op) => op.tbl === tbl).map((op) => op.key));
	/** The same goods were handed back on two devices, or their count changed on both. Take the double part out again. */
	const correct = (line, count) => {
		if (!count || !line.product_id) return;
		const place = line.stock_source === "office" ? "office_qty" : "godown_qty";
		const key = `${line.product_id} ${place}`;
		stock.set(key, [
			line.product_id,
			place,
			(stock.get(key)?.[2] ?? 0) + count
		]);
	};
	for (const { tbl, key, op } of ops) {
		const [gone, data] = state.get(at(tbl, key));
		const [alive, column] = [data !== null && !gone, STOCK_LINES[tbl]];
		if (op.gone) {
			if (column) correct(op.was, (alive ? data[column] || 0 : 0) - (op.was[column] || 0));
			if (alive) set(tbl, key, [1, data]);
			continue;
		}
		if (!alive && !op.new) {
			if (column) correct(data ?? {}, (op.add?.[column] ?? 0) + (op.set?.[column] || 0) - (op.was?.[column] || 0));
			if (Object.keys(op.set ?? {}).some((one) => !NOT_WORTH_TELLING.includes(one))) notes.push(`${label(tbl, data)} was changed here but had been deleted on another device. It stays deleted.`);
			continue;
		}
		if (alive && !op.new) for (const [one, value] of Object.entries(op.set ?? {})) {
			const theirs = data[one] ?? null;
			if (one === column) correct(data, (theirs || 0) - (op.was?.[one] || 0));
			if (NOT_WORTH_TELLING.includes(one) || same(theirs, value) || same(theirs, op.was?.[one])) continue;
			notes.push(`${label(tbl, data)}, ${one.replaceAll("_", " ")}${["users", "settings"].includes(tbl) ? "" : `: “${value ?? ""}” replaced “${theirs ?? ""}”`}`.slice(0, 400));
		}
		set(tbl, key, [0, change(data, op)]);
	}
	await need("products", [...stock.values()].map(([product]) => keyOf([product])));
	for (const [product, place, count] of stock.values()) {
		const [gone, data] = state.get(at("products", keyOf([product])));
		if (data && !gone) set("products", keyOf([product]), [0, {
			...data,
			[place]: (data[place] || 0) + count,
			quantity: (data.quantity || 0) + count
		}]);
	}
	return {
		changed: [...changed].map(([mark, [tbl, key]]) => {
			const [gone, data] = state.get(mark);
			return [
				tbl,
				key,
				gone,
				ascii(data)
			];
		}),
		notes
	};
}
/** Puts merged records into the real tables. Anything it has to settle itself counts as a change made here, and every device settles it the same way, so they all end up equal. */
var Writer = class {
	db;
	columns = /* @__PURE__ */ new Map();
	constructor(db) {
		this.db = db;
	}
	async open() {
		for (const tbl of Object.keys(TABLES)) this.columns.set(tbl, (await this.db.all(`PRAGMA table_info(${tbl})`)).map((row) => row.name));
		return this;
	}
	dirty(tbl, pk) {
		return this.db.later(`INSERT OR IGNORE INTO sync_dirty SELECT ?, json_array(${pk.map(() => "?").join()})`, [tbl, ...pk]);
	}
	pk(tbl, data) {
		return TABLES[tbl].map((column) => data[column]);
	}
	/** Frees unique values first, so that records may swap or pass on a name in one go. */
	async park(tbl, pks) {
		for (const pk of pks) await this.db.later(`UPDATE ${tbl} SET ${UNIQUE[tbl][0].at(-1)}='~'||id WHERE id=?`, pk);
	}
	only(tbl, data) {
		return Object.fromEntries(this.columns.get(tbl).filter((column) => column in data).map((column) => [column, data[column]]));
	}
	insert(tbl, data) {
		return this.db.later(`INSERT INTO ${tbl}(${Object.keys(data).join()}) VALUES(${Object.keys(data).map(() => "?").join()})`, Object.values(data));
	}
	async write(tbl, source) {
		let data = this.only(tbl, source);
		const pk = this.pk(tbl, data);
		if (tbl in UNIQUE) {
			const settled = await this.settle(tbl, data);
			if (!settled) return;
			data = settled;
		}
		const now = await fetchRow(this.db, tbl, pk);
		if (!now) return this.insert(tbl, data);
		if (Object.entries(data).every(([column, value]) => same(now[column], value))) return;
		await this.db.later(`UPDATE ${tbl} SET ${Object.keys(data).map((column) => `${column}=?`).join()} WHERE ${where(tbl)}`, [...Object.values(data), ...pk]);
		if (tbl === "users" && (now.password_hash !== data.password_hash || !(data.active ?? 1))) await this.db.later("DELETE FROM signins WHERE user_id=?", pk);
	}
	delete(tbl, pk) {
		return this.db.later(`DELETE FROM ${tbl} WHERE ${where(tbl)}`, pk);
	}
	async settle(tbl, data) {
		const [columns, how] = UNIQUE[tbl];
		const last = columns.at(-1);
		while ((data[last] ?? null) !== null) {
			const other = await this.db.one(`SELECT * FROM ${tbl} WHERE ${columns.map((column) => `${column}=? COLLATE NOCASE`).join(" AND ")} AND id<>?`, [...columns.map((column) => data[column]), data.id]);
			if (!other) return data;
			const [first, second] = data.id < other.id ? [data, other] : [other, data];
			if (how === "rename") {
				let name = second[last];
				while (name === second[last] || await this.db.one(`SELECT 1 FROM ${tbl} WHERE ${last}=? COLLATE NOCASE`, [name])) name += `-${Math.floor(second.id / BLOCK) + 1}`;
				await this.dirty(tbl, [second.id]);
				if (second.id === data.id) data = {
					...data,
					[last]: name
				};
				else await this.db.run(`UPDATE ${tbl} SET ${last}=? WHERE id=?`, [name, second.id]);
				continue;
			}
			const merged = Object.fromEntries(Object.keys(first).map((column) => [column, (first[column] ?? "") === "" ? second[column] ?? null : first[column]]));
			for (const [child, column] of POINTERS[tbl] ?? []) {
				for (const { id } of await this.db.all(`SELECT id FROM ${child} WHERE ${column}=?`, [second.id])) await this.dirty(child, [id]);
				await this.db.run(`UPDATE ${child} SET ${column}=? WHERE ${column}=?`, [first.id, second.id]);
			}
			if (Object.keys(merged).some((column) => !same(merged[column], first[column]))) await this.dirty(tbl, [first.id]);
			await this.dirty(tbl, [second.id]);
			await this.db.run(`DELETE FROM ${tbl} WHERE id=?`, [other.id]);
			if (first.id === data.id) return merged;
			await this.db.run(`DELETE FROM ${tbl} WHERE id=?`, [data.id]);
			await this.insert(tbl, merged);
			return null;
		}
		return data;
	}
	/** A record may arrive whose parent was deleted on another device. Notes and memberships go with the parent. For real work, such as a job for a deleted contact, the parent comes back. */
	async mendLinks() {
		const { db } = this;
		await db.run("DELETE FROM signins WHERE user_id NOT IN (SELECT id FROM users)");
		for (const [child, column] of POINTERS.assets) for (const row of await db.all(`SELECT id,${column} AS asset FROM ${child} WHERE ${column} IS NOT NULL AND ${column} NOT IN (SELECT id FROM assets)`)) {
			const old = await db.one("SELECT data FROM sync_base WHERE tbl='assets' AND key=?", [keyOf([row.asset])]);
			const found = await db.one("SELECT id FROM assets WHERE serial_key=?", [old ? JSON.parse(old.data).serial_key : null]);
			await db.run(`UPDATE ${child} SET ${column}=? WHERE id=?`, [found?.id ?? null, row.id]);
			await this.dirty(child, [row.id]);
		}
		const rules = {};
		for (let round = 0; round < 20; round++) {
			const broken = await db.all("PRAGMA foreign_key_check");
			if (!broken.length) return;
			for (const { table, rowid, parent, fkid } of broken) {
				const rule = (rules[table] ??= await db.all(`PRAGMA foreign_key_list(${table})`)).find((one) => one.id === fkid);
				const child = await db.one(`SELECT * FROM ${table} WHERE rowid=?`, [rowid]);
				if (!child || await db.one(`SELECT 1 FROM ${parent} WHERE id=?`, [child[rule.from]])) continue;
				const old = await db.one("SELECT data FROM sync_base WHERE tbl=? AND key=?", [parent, keyOf([child[rule.from]])]);
				if (rule.on_delete === "CASCADE") {
					if (table in TABLES) await this.dirty(table, this.pk(table, child));
					await db.run(`DELETE FROM ${table} WHERE rowid=?`, [rowid]);
				} else if (!old) {
					const [changed, number] = await mendLink(db, table, rowid);
					await this.dirty(changed, [number]);
				} else {
					const data = JSON.parse(old.data);
					if (parent === "users") data.active = 0;
					await this.write(parent, data);
					await this.dirty(parent, [data.id]);
				}
			}
		}
		throw new SyncError("Some linked records could not be matched up. Nothing was changed on this device.");
	}
};
/** Brings the real tables up to date. Runs inside local(quiet). first: the tables are empty. */
async function receive(db, news, lastOp, seq, first = false) {
	if (!first) await collect(db);
	const touched = new Map((await db.all("SELECT DISTINCT tbl,key FROM sync_ops WHERE n<=?", [lastOp])).map((row) => [`${row.tbl}\n${row.key}`, [row.tbl, row.key]]));
	await db.run("DELETE FROM sync_ops WHERE n<=?", [lastOp]);
	const writer = await new Writer(db).open();
	const final = Object.fromEntries(Object.keys(TABLES).map((tbl) => [tbl, []]));
	for (const { tbl, key, gone, data } of news) {
		if (!(tbl in TABLES)) continue;
		await db.later("INSERT INTO sync_base VALUES(?,?,?,?) ON CONFLICT(tbl,key) DO UPDATE SET gone=excluded.gone,data=excluded.data", [
			tbl,
			key,
			gone,
			data
		]);
		if (!first) touched.set(`${tbl}\n${key}`, [tbl, key]);
		else if (!gone) {
			const row = JSON.parse(data);
			final[tbl].push({
				pk: writer.pk(tbl, row),
				data: row
			});
		}
	}
	const waiting = !first && Boolean(await db.one("SELECT 1 FROM sync_ops LIMIT 1"));
	for (const [tbl, key] of touched.values()) {
		const row = await db.one("SELECT gone,data FROM sync_base WHERE tbl=? AND key=?", [tbl, key]);
		const base = row ? JSON.parse(row.data) : null;
		const data = waiting ? await expected(db, tbl, key) : !row || row.gone ? null : base;
		if (base || data) final[tbl].push({
			pk: writer.pk(tbl, data ?? base),
			data
		});
	}
	for (const [tbl, rows] of Object.entries(final)) {
		if (tbl in UNIQUE) rows.sort((a, b) => Number(a.pk[0]) - Number(b.pk[0]));
		if (!first && tbl in UNIQUE) await writer.park(tbl, rows.map((row) => row.pk));
		for (const { pk, data } of rows) if (!data) await writer.delete(tbl, pk);
		const used = /* @__PURE__ */ new Set();
		const mark = (data) => {
			const columns = UNIQUE[tbl]?.[0];
			return columns && (data[columns.at(-1)] ?? null) !== null ? columns.map((column) => String(data[column]).toLowerCase()).join("\n") : "";
		};
		for (const { data } of rows) {
			if (!data) continue;
			const one = first ? mark(data) : "";
			if (first && !(one && used.has(one))) {
				if (one) used.add(one);
				await writer.insert(tbl, writer.only(tbl, data));
			} else await writer.write(tbl, data);
		}
	}
	if (touched.size || first) await writer.mendLinks();
	await put$1(db, { cursor: seq });
}
async function syncStatus(db) {
	const state = Object.fromEntries((await db.all("SELECT key,value FROM sync_state")).map((row) => [row.key, row.value]));
	if (state.on !== "1") return null;
	return {
		name: deviceLabel(state.name ?? ""),
		num: Number(state.num),
		last_ok: state.last_ok ?? "",
		error: state.error ?? "",
		stopped: state.stopped === "1",
		clock: Number(state.clock) || 0,
		waiting: await db.value("SELECT (SELECT COUNT(*) FROM sync_dirty)+(SELECT COUNT(*) FROM sync_ops)")
	};
}
var Engine = class {
	db;
	connect;
	keys;
	line = Promise.resolve();
	remote = null;
	beat = 0;
	timer;
	pause = 5;
	running = false;
	caughtUp = false;
	/** Whether this device was removed from the shared data, or the data was replaced for everyone. */
	lost = false;
	constructor(db, connect, keys) {
		this.db = db;
		this.connect = connect;
		this.keys = keys;
	}
	/** One thing at a time with the server. */
	alone(work) {
		const mine = this.line.then(work);
		this.line = mine.catch(() => void 0);
		return mine;
	}
	async server() {
		if (!this.remote?.isOpen) {
			const login = await this.keys.load();
			if (!login) throw new SyncError("The login of the shared database is missing. Enter it again.", true);
			this.remote = await new Remote(this.connect, login).open();
		}
		return this.remote;
	}
	async drop() {
		const old = this.remote;
		this.remote = null;
		await old?.close();
	}
	async using(login, work) {
		const server = await new Remote(this.connect, login).open();
		try {
			return await work(server);
		} finally {
			await server.close();
		}
	}
	async now() {
		return moment(await this.db.value("SELECT value FROM settings WHERE key='timezone'") ?? DEFAULTS.timezone);
	}
	/** One complete sync. Returns true when everything is exchanged. */
	cycle() {
		return this.alone(async () => {
			const [on, before] = await this.db.hold(async () => [await stateOf(this.db, "on"), await stateOf(this.db, "error") ?? ""]);
			if (on !== "1") return false;
			try {
				await this.exchange();
			} catch (error) {
				await this.drop();
				const known = error instanceof SyncError ? error : new SyncError("Something unexpected stopped the sync. Your work is saved on this device.");
				if (!(error instanceof SyncError)) console.error(error);
				this.lost = known.gone;
				await this.db.hold(() => put$1(this.db, {
					error: known.message,
					stopped: Number(known.stop)
				}));
				if (known.message !== before) this.db.changed();
				throw known;
			}
			await this.db.hold(async () => put$1(this.db, {
				error: "",
				stopped: 0,
				last_ok: await this.now()
			}));
			this.lost = false;
			if (before) this.db.changed();
			return true;
		});
	}
	async exchange() {
		const { db } = this;
		const server = await this.server();
		const [workspace, num, token] = await db.hold(async () => [
			await stateOf(db, "workspace") ?? "",
			Number(await stateOf(db, "num")),
			await stateOf(db, "token") ?? ""
		]);
		if (!this.caughtUp) {
			await local(db, () => catchUp(db));
			this.caughtUp = true;
		}
		for (let round = 0; round < 8; round++) {
			const { ops, cursor } = await local(db, async () => {
				await collect(db);
				return {
					ops: await db.all("SELECT n,tbl,key,op FROM sync_ops ORDER BY n"),
					cursor: Number(await stateOf(db, "cursor"))
				};
			});
			const head = await server.head(num, token);
			if (!ops.length && head?.workspace === workspace && head.seq === cursor) break;
			const { news, lastOp, seq, notes } = await server.exchange(workspace, num, token, ops, cursor, mergeOnServer);
			await local(db, async () => {
				if (Number(await stateOf(db, "cursor")) === cursor) await receive(db, news, lastOp, seq);
			}, true);
			await local(db, async () => {
				await linkDevices(db);
				await fewerStates(db);
				for (const detail of notes.slice(0, 50)) await db.add("activity_log", {
					username: "system",
					action: "Changed on two devices",
					module: "Sync",
					detail,
					created_at: await this.now()
				});
			});
			db.shop = null;
			if (ops.length || news.some((row) => row.by !== num)) db.changed();
		}
		if (Date.now() - this.beat > 6e4) {
			await server.seen(num, utc());
			const clock = await server.clock();
			await db.hold(() => put$1(db, { clock }));
			this.beat = Date.now();
		}
	}
	/** What is in that database: null when it is empty. */
	look(login, prepare = true) {
		return this.alone(() => this.using(login, (server) => server.look(prepare)));
	}
	/** Puts this device's data in the shared database and starts syncing. */
	begin(login, name, replace = false) {
		return this.alone(async () => {
			const { db } = this;
			await this.mustBeOff();
			await this.using(login, async (server) => {
				await server.prepare();
				const { records, num } = await local(db, async () => {
					await mendLinks(db);
					let highest = 0;
					for (const [tbl, pk] of Object.entries(TABLES)) if (pk === ID) highest = Math.max(highest, Math.floor(await db.value(`SELECT COALESCE(MAX(id),0) FROM ${tbl}`) / BLOCK));
					const block = Math.max(highest, Number(await stateOf(db, "block") ?? 0));
					await useBlock(db, block);
					for (const table of [
						"sync_base",
						"sync_ops",
						"sync_dirty"
					]) await db.run(`DELETE FROM ${table}`);
					const records = [];
					for (const [tbl, pk] of Object.entries(TABLES)) for (const row of await db.all(`SELECT * FROM ${tbl}${tbl === "settings" ? ` WHERE ${NOT_OWN}` : ""}`)) records.push([
						tbl,
						keyOf(pk.map((column) => row[column])),
						0,
						ascii(row)
					]);
					for (const [tbl, key, , data] of records) await db.later("INSERT INTO sync_base VALUES(?,?,0,?)", [
						tbl,
						key,
						data
					]);
					await watch(db);
					return {
						records,
						num: block + 1
					};
				});
				try {
					const made = await server.create(records, num, name, utc(), replace);
					await this.turnOn(login, {
						...made,
						num,
						name
					});
				} catch (error) {
					await local(db, () => this.forget());
					throw error;
				}
			});
		});
	}
	/** Replaces this device's data with the shared data and starts syncing. before: runs when everything has arrived and nothing has changed yet. */
	join(login, name, before = async () => void 0) {
		return this.alone(async () => {
			const { db } = this;
			await this.mustBeOff();
			await this.using(login, async (server) => {
				await server.prepare();
				const { workspace, num, token } = await server.register(name, utc());
				const { news, lastOp, seq } = await server.exchange(workspace, num, token, [], 0, mergeOnServer);
				await before();
				await local(db, async () => {
					await this.forget();
					for (const tbl of Object.keys(TABLES)) await db.run(`DELETE FROM ${tbl}${tbl === "settings" ? ` WHERE ${NOT_OWN}` : ""}`);
					for (const table of [
						"signins",
						"invites",
						"sync_ids"
					]) await db.run(`DELETE FROM ${table}`);
					await receive(db, news, lastOp, seq, true);
					await seed(db);
					await useBlock(db, num - 1);
					await watch(db);
					if (!await db.one("SELECT 1 FROM users WHERE active=1")) throw new SyncError("The shared database has no active accounts, so nobody could sign in. Nothing was changed on this device.");
				}, true);
				await this.turnOn(login, {
					workspace,
					num,
					token,
					seq,
					name
				});
			});
		});
	}
	async turnOn(login, state) {
		const { seq, ...rest } = state;
		this.lost = false;
		await this.keys.save(login);
		await local(this.db, async () => put$1(this.db, {
			...rest,
			on: 1,
			cursor: seq,
			error: "",
			stopped: 0,
			last_ok: await this.now()
		}));
		this.db.shop = null;
		await this.drop();
		this.nudge();
	}
	async mustBeOff() {
		if (await this.db.hold(() => stateOf(this.db, "on")) === "1") throw new SyncError("Disconnect from the current shared database first.");
	}
	async forget() {
		await unwatch(this.db);
		for (const table of [
			"sync_base",
			"sync_ops",
			"sync_dirty"
		]) await this.db.run(`DELETE FROM ${table}`);
		await this.db.run("DELETE FROM sync_state WHERE key NOT IN ('block','quiet')");
	}
	/** Stops syncing. This device keeps all data and works on alone. */
	end() {
		return this.alone(async () => {
			try {
				const [num, token] = await this.db.hold(async () => [Number(await stateOf(this.db, "num")), await stateOf(this.db, "token") ?? ""]);
				await (await this.server()).leave(num, token);
			} catch {}
			await local(this.db, () => this.forget());
			await this.drop();
			await this.keys.save(null);
		});
	}
	/** Another user name, password or address for the same shared database. */
	newLogin(login) {
		return this.alone(async () => {
			const found = await this.using(login, (server) => server.look());
			if (!found || found.workspace !== await this.db.hold(() => stateOf(this.db, "workspace"))) throw new SyncError("That database holds the data of a different shop. Disconnect first if you want to switch.");
			await this.keys.save(login);
			await this.db.hold(() => put$1(this.db, { stopped: 0 }));
			await this.drop();
			this.nudge();
		});
	}
	devices(own) {
		return this.alone(async () => {
			try {
				return await (await this.server()).devices(own);
			} catch (error) {
				await this.drop();
				throw error;
			}
		});
	}
	remove(num, own) {
		return this.alone(async () => {
			try {
				await (await this.server()).remove(num, own);
			} catch (error) {
				await this.drop();
				throw error;
			}
		});
	}
	start() {
		this.running = true;
		this.plan(.5);
	}
	stop() {
		this.running = false;
		clearTimeout(this.timer);
		return this.alone(() => this.drop());
	}
	/** Something was saved here, so send it soon. A page often saves more than once. */
	nudge() {
		if (this.running) this.plan(.4);
	}
	plan(seconds) {
		clearTimeout(this.timer);
		this.timer = setTimeout(async () => {
			try {
				await this.cycle();
				this.pause = 5;
			} catch (error) {
				this.pause = error instanceof SyncError && error.stop ? 60 : Math.min(30, this.pause * 2);
			}
			if (this.running) this.plan(globalThis.document?.hidden ? Math.max(20, this.pause) : this.pause);
		}, seconds * 1e3);
	}
};
// src/core/xlsx.ts
var escape$1 = (text) => text.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\ufffe\uffff]/g, "").replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll("\"", "&quot;");
var HEAD = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n";
var MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
var OFFICE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
var PACKAGE = "http://schemas.openxmlformats.org/package/2006";
var column = (index) => (index >= 26 ? column(Math.floor(index / 26) - 1) : "") + String.fromCharCode(65 + index % 26);
/** Excel counts days from the end of 1899. */
var serial = (date) => Math.round((Date.parse(`${date}T00:00:00Z`) - Date.UTC(1899, 11, 30)) / 864e5);
var [TEXT, MONEY, WHOLE, DATE, BOLD, HEADING, SUM, COUNT] = [
	0,
	1,
	2,
	3,
	4,
	5,
	6,
	7
];
var STYLES = `${HEAD}<styleSheet xmlns="${MAIN}"><numFmts count="1"><numFmt numFmtId="164" formatCode="dd\\-mmm\\-yyyy"/></numFmts><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FFDDE6F7"/><bgColor indexed="64"/></patternFill></fill></fills><borders count="1"><border/></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="8">${[
	[
		0,
		0,
		0
	],
	[
		2,
		0,
		0
	],
	[
		0,
		0,
		0
	],
	[
		164,
		0,
		0
	],
	[
		0,
		1,
		0
	],
	[
		0,
		1,
		2
	],
	[
		2,
		1,
		0
	],
	[
		0,
		1,
		0
	]
].map(([format, font, fill]) => `<xf numFmtId="${format}" fontId="${font}" fillId="${fill}" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1"/>`).join("")}</cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>`;
function sheetXml({ rows, head, whole = [] }) {
	const widths = [];
	const body = rows.map((cells, at) => `<row r="${at + 1}">${cells.map((cell, index) => {
		if (cell === "") return "";
		const place = `r="${column(index)}${at + 1}"`;
		const wide = typeof cell === "string" ? cell.length : 12;
		if (at > 0 || index > 0) widths[index] = Math.max(widths[index] ?? 0, wide);
		if (typeof cell === "object") return `<c ${place} s="${DATE}"><v>${serial(cell.date)}</v></c>`;
		if (typeof cell === "number") return `<c ${place} s="${at < head ? whole.includes(index) ? COUNT : SUM : whole.includes(index) ? WHOLE : MONEY}"><v>${cell}</v></c>`;
		return `<c ${place} s="${at === head ? HEADING : at < head ? BOLD : TEXT}" t="inlineStr"><is><t xml:space="preserve">${escape$1(cell)}</t></is></c>`;
	}).join("")}</row>`).join("");
	const cols = Array.from(widths, (width, index) => `<col min="${index + 1}" max="${index + 1}" width="${Math.min(46, Math.max(9, width ?? 0) + 2)}" customWidth="1"/>`).join("");
	return `${HEAD}<worksheet xmlns="${MAIN}"><sheetViews><sheetView workbookViewId="0"><pane ySplit="${head + 1}" topLeftCell="A${head + 2}" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>${cols && `<cols>${cols}</cols>`}<sheetData>${body}</sheetData></worksheet>`;
}
var CRC = Uint32Array.from({ length: 256 }, (_, index) => {
	let value = index;
	for (let bit = 0; bit < 8; bit++) value = value & 1 ? 0xedb88320 ^ value >>> 1 : value >>> 1;
	return value;
});
var crc = (bytes) => {
	let value = 0xffffffff;
	for (const byte of bytes) value = CRC[(value ^ byte) & 255] ^ value >>> 8;
	return (value ^ 0xffffffff) >>> 0;
};
function zip(files) {
	const [parts, index] = [[], []];
	let at = 0;
	for (const [path, text] of files) {
		const [name, data] = [new TextEncoder().encode(path), new TextEncoder().encode(text)];
		const about = /* @__PURE__ */ new DataView(/* @__PURE__ */ new ArrayBuffer(26));
		[
			20,
			2048,
			0,
			0,
			33
		].forEach((value, place) => about.setUint16(place * 2, value, true));
		[
			crc(data),
			data.length,
			data.length
		].forEach((value, place) => about.setUint32(10 + place * 4, value, true));
		about.setUint16(22, name.length, true);
		const facts = new Uint8Array(about.buffer);
		const entry = /* @__PURE__ */ new DataView(/* @__PURE__ */ new ArrayBuffer(46));
		entry.setUint32(0, 33639248, true);
		entry.setUint16(4, 20, true);
		entry.setUint32(42, at, true);
		const row = new Uint8Array(entry.buffer);
		row.set(facts, 6);
		index.push(row, name);
		parts.push(Uint8Array.of(80, 75, 3, 4), facts, name, data);
		at += 30 + name.length + data.length;
	}
	const size = index.reduce((sum, part) => sum + part.length, 0);
	const end = /* @__PURE__ */ new DataView(/* @__PURE__ */ new ArrayBuffer(22));
	end.setUint32(0, 0x6054b50, true);
	end.setUint16(8, files.length, true);
	end.setUint16(10, files.length, true);
	end.setUint32(12, size, true);
	end.setUint32(16, at, true);
	const all = [
		...parts,
		...index,
		new Uint8Array(end.buffer)
	];
	const result = new Uint8Array(all.reduce((sum, part) => sum + part.length, 0));
	let place = 0;
	for (const part of all) {
		result.set(part, place);
		place += part.length;
	}
	return result;
}
/** The file for a list of sheets as [title, headings, rows]. Days become real dates. */
function book(sheets) {
	const used = /* @__PURE__ */ new Set();
	return xlsx(sheets.map(([title, head, rows]) => {
		const plain = title.replace(/[\[\]:*?/\\]/g, " ").slice(0, 28).trim() || "Sheet";
		let name = plain;
		for (let n = 2; used.has(name.toLowerCase()); n++) name = `${plain} ${n}`;
		used.add(name.toLowerCase());
		const whole = head.flatMap((_, i) => rows.every((row) => typeof row[i] !== "number" || Number.isInteger(row[i])) ? [i] : []);
		return {
			name,
			head: 0,
			whole,
			rows: [head, ...rows.map((row) => row.map((cell) => cell === null ? "" : typeof cell === "string" && /^\d{4}-\d\d-\d\d$/.test(cell) && !Number.isNaN(Date.parse(cell)) ? { date: cell } : cell))]
		};
	}));
}
function xlsx(sheets) {
	const numbered = sheets.map((sheet, index) => ({
		sheet,
		id: index + 1
	}));
	const type = "application/vnd.openxmlformats-officedocument.spreadsheetml";
	return zip([
		["[Content_Types].xml", `${HEAD}<Types xmlns="${PACKAGE}/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="${type}.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="${type}.styles+xml"/>${numbered.map(({ id }) => `<Override PartName="/xl/worksheets/sheet${id}.xml" ContentType="${type}.worksheet+xml"/>`).join("")}</Types>`],
		["_rels/.rels", `${HEAD}<Relationships xmlns="${PACKAGE}/relationships"><Relationship Id="rId1" Type="${OFFICE}/officeDocument" Target="xl/workbook.xml"/></Relationships>`],
		["xl/workbook.xml", `${HEAD}<workbook xmlns="${MAIN}" xmlns:r="${OFFICE}"><sheets>${numbered.map(({ sheet, id }) => `<sheet name="${escape$1(sheet.name)}" sheetId="${id}" r:id="rId${id}"/>`).join("")}</sheets></workbook>`],
		["xl/_rels/workbook.xml.rels", `${HEAD}<Relationships xmlns="${PACKAGE}/relationships">${numbered.map(({ id }) => `<Relationship Id="rId${id}" Type="${OFFICE}/worksheet" Target="worksheets/sheet${id}.xml"/>`).join("")}<Relationship Id="rId${sheets.length + 1}" Type="${OFFICE}/styles" Target="styles.xml"/></Relationships>`],
		["xl/styles.xml", STYLES],
		...numbered.map(({ sheet, id }) => [`xl/worksheets/sheet${id}.xml`, sheetXml(sheet)])
	]);
}
// src/net/mail.ts
/** `later` is when there was no connection, so it can be sent once there is. */
var MailError = class extends Error {
	later;
	constructor(message, later = false) {
		super(message);
		this.name = "MailError";
		this.later = later;
	}
};
var PROVIDERS = [
	[
		"smtp.gmail.com",
		"Gmail",
		"Turn on 2-Step Verification in your Google account, then make an app password at myaccount.google.com/apppasswords. Your usual Gmail password does not work here."
	],
	[
		"smtp.mail.yahoo.com",
		"Yahoo",
		"In Yahoo, open Account security and make an app password. Your usual password does not work here."
	],
	[
		"smtp.zoho.in",
		"Zoho Mail (India)",
		"If two-factor sign-in is on, make an app password under Security in your Zoho account."
	],
	[
		"",
		"Another one",
		"Ask your email provider for the SMTP server that uses SSL/TLS on port 465. Outlook.com and Microsoft 365 do not work here, because they no longer accept passwords."
	]
];
var encoder$1 = new TextEncoder();
var base64 = (bytes) => {
	let text = "";
	for (let i = 0; i < bytes.length; i += 8192) text += String.fromCharCode(...bytes.subarray(i, i + 8192));
	return btoa(text);
};
var inBase64 = (text) => base64(encoder$1.encode(text));
var wrapped = (text) => text.replace(/.{1,76}/g, "$&\r\n");
/** Nothing typed may start a header of its own. */
var oneLine = (text) => text.replace(/[\x00-\x1f\x7f]+/g, " ").trim();
/** Headers are plain ASCII. Other letters go in short encoded words, never cut inside a letter. */
function header(text) {
	const line = oneLine(text);
	if (/^[\x20-\x7e]*$/.test(line) && !line.includes("=?") && line.length < 200) return line;
	const parts = [""];
	for (const letter of line) if (encoder$1.encode(parts.at(-1) + letter).length > 42) parts.push(letter);
	else parts[parts.length - 1] += letter;
	return parts.map((part) => `=?UTF-8?B?${inBase64(part)}?=`).join("\r\n ");
}
var named = (name, address) => {
	const text = header(name);
	return text ? `${text.startsWith("=?") ? text : `"${text.replace(/["\\]/g, "\\$&")}"`} <${address}>` : `<${address}>`;
};
var ADDRESS = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/;
/** Addresses typed with commas, semicolons or spaces between them. */
function addresses(text) {
	const list = [...new Set(text.split(/[\s,;]+/).filter(Boolean))];
	if (!list.length) throw new MailError("Enter the email address to send to.");
	const wrong = list.find((each) => !ADDRESS.test(each));
	if (wrong) throw new MailError(`${wrong} is not an email address.`);
	return list;
}
/** Checks what was typed. Google shows its app passwords with spaces that are not part of them. */
function cleanAccount({ email, password, host, port }) {
	const account = {
		email: email.trim(),
		password: host.trim() === "smtp.gmail.com" ? password.replace(/\s/g, "") : password,
		host: host.trim().toLowerCase(),
		port
	};
	if (!ADDRESS.test(account.email)) throw new MailError("Enter your full email address.");
	if (!account.password) throw new MailError("Enter the app password.");
	if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(account.host)) throw new MailError("Enter the address of the mail server, such as smtp.example.com.");
	if (!Number.isInteger(port) || port < 1 || port > 65535) throw new MailError("Enter the port of the mail server. It is usually 465.");
	if (port === 587 || port === 25) throw new MailError("Use the port for SSL/TLS, which is usually 465.");
	return account;
}
function compose(account, mail, now = /* @__PURE__ */ new Date(), id = crypto.randomUUID()) {
	const edge = `ease-${id}`;
	const head = [
		`From: ${named(mail.from, account.email)}`,
		`To: ${mail.to.join(",\r\n ")}`,
		`Subject: ${header(mail.subject)}`,
		`Date: ${now.toUTCString().replace("GMT", "+0000")}`,
		`Message-ID: <${id}@${account.email.split("@")[1]}>`,
		"MIME-Version: 1.0"
	];
	const text = [
		"Content-Type: text/plain; charset=utf-8",
		"Content-Transfer-Encoding: base64",
		"",
		wrapped(inBase64(mail.text.replace(/\r?\n/g, "\r\n")))
	];
	if (!mail.file) return [...head, ...text].join("\r\n");
	const name = oneLine(mail.file.name).replace(/[\\/"]/g, "-");
	const coded = encodeURIComponent(name).replace(/['()*]/g, (each) => `%${each.charCodeAt(0).toString(16).toUpperCase()}`);
	return [
		...head,
		`Content-Type: multipart/mixed; boundary="${edge}"`,
		"",
		`--${edge}`,
		...text,
		`--${edge}`,
		`Content-Type: ${mail.file.type}`,
		"Content-Transfer-Encoding: base64",
		`Content-Disposition: attachment; filename="${name.replace(/[^\x20-\x7e]/g, "_")}";\r\n filename*=UTF-8''${coded}`,
		"",
		wrapped(base64(mail.file.bytes)),
		`--${edge}--`,
		""
	].join("\r\n");
}
/** Signs in and, with a mail, sends it. Without one it only checks the account. */
async function sendMail(connect, account, mail, ca) {
	const lost = () => new MailError(`The connection to ${account.host} was lost. Check your internet.`, true);
	let socket;
	try {
		socket = await connect({
			engine: "web",
			host: account.host,
			port: account.port,
			tls: "verify",
			timeout: 6e4,
			ca
		});
	} catch (error) {
		if (error.code === "tls") throw new MailError(`A safe connection to ${account.host} could not be made. Check the server and port, and whether an antivirus program scans email.`);
		throw new MailError(`${account.host} could not be reached. Check your internet.`, true);
	}
	const decoder = new TextDecoder();
	let waiting = "";
	/** One reply can have several lines. The last has a space after its number. */
	const reply = async () => {
		for (;;) {
			const whole = /^(?:\d{3}-.*\r?\n)*(\d{3})(?: .*)?\r?\n/.exec(waiting);
			if (whole) {
				waiting = waiting.slice(whole[0].length);
				return {
					code: Number(whole[1]),
					text: whole[0].replace(/^\d{3}[ -]?/gm, "").trim()
				};
			}
			if (waiting.length > 65536) throw new MailError(`${account.host} did not reply like a mail server.`);
			let bytes;
			try {
				bytes = await socket.read();
			} catch {
				throw lost();
			}
			if (!bytes) throw lost();
			waiting += decoder.decode(bytes, { stream: true });
		}
	};
	const say = async (line) => {
		try {
			await socket.write(encoder$1.encode(`${line}\r\n`));
		} catch {
			throw lost();
		}
		return reply();
	};
	const expect = (answer, wanted, what) => {
		if (answer.code !== wanted) throw new MailError(`${what} ${account.host} says: ${answer.text.replace(/\s+/g, " ").slice(0, 300)}`);
		return answer;
	};
	try {
		expect(await reply(), 220, "The mail server is not ready.");
		const able = expect(await say("EHLO ease.local"), 250, "The mail server refused the connection.").text;
		let entered;
		if (/^AUTH\b.*\bPLAIN\b/im.test(able)) entered = await say(`AUTH PLAIN ${inBase64(`\0${account.email}\0${account.password}`)}`);
		else {
			expect(await say("AUTH LOGIN"), 334, "The mail server does not accept a password.");
			expect(await say(inBase64(account.email)), 334, "The mail server did not accept the address.");
			entered = await say(inBase64(account.password));
		}
		if ([534, 535].includes(entered.code)) throw new MailError(`${account.host} did not accept the email address or password.${account.host === "smtp.gmail.com" ? " Use an app password, not your usual Gmail password." : " Many providers need an app password."}`);
		expect(entered, 235, "Could not sign in.");
		if (mail) {
			expect(await say(`MAIL FROM:<${account.email}>`), 250, "The mail was not accepted.");
			for (const to of mail.to) {
				const { code, text } = await say(`RCPT TO:<${to}>`);
				if (code !== 251) expect({
					code,
					text
				}, 250, `Mail to ${to} was not accepted.`);
			}
			expect(await say("DATA"), 354, "The mail was not accepted.");
			expect(await say(`${compose(account, mail).replace(/^\./gm, "..").replace(/(?:\r\n)*$/, "\r\n")}.`), 250, "The mail was not sent.");
		}
		await socket.write(encoder$1.encode("QUIT\r\n")).catch(() => void 0);
	} finally {
		await socket.close().catch(() => void 0);
	}
}
// src/calls/base.ts
/** `any`: at least one of these rights is needed, if there are any. 'admin' means an administrator. */
var read = (any, run) => ({
	kind: "read",
	any,
	run
});
var save = (any, run) => ({
	kind: "save",
	any,
	run
});
var slow = (any, run) => ({
	kind: "slow",
	any,
	run
});
var open = (call) => ({
	...call,
	way: "open"
});
var first = (call) => ({
	...call,
	way: "first"
});
var SIZE = 25;
async function list$1(c, sql, params, a, each = (row) => row) {
	const size = Math.min(2e3, id(a.take) || SIZE);
	const total = await c.db.value(`SELECT COUNT(*) FROM (${sql})`, params);
	const page = Math.min(id(a.page) || 1, Math.max(1, Math.ceil(total / size)));
	return {
		rows: await Promise.all((await c.db.all(`${sql} LIMIT ? OFFSET ?`, [
			...params,
			size,
			(page - 1) * size
		])).map(each)),
		total,
		page,
		size
	};
}
var id = (value) => {
	const found = Number(value);
	return Number.isInteger(found) && found > 0 ? found : 0;
};
var team = (c) => c.db.all("SELECT username, COALESCE(NULLIF(full_name,''),username) AS name FROM users WHERE active=1 ORDER BY name COLLATE NOCASE");
// src/net/http.ts
var MAX = 0x8000000;
var encoder = new TextEncoder();
var decoder = new TextDecoder();
/** Plain http is only for this computer or the local network. */
async function http(connect, address, { method = "GET", headers = {}, body = "", timeout = 3e4, ca = void 0 } = {}) {
	const url = new URL(address);
	const secure = url.protocol === "https:";
	if (!secure && (url.protocol !== "http:" || !isPrivateHost(url.hostname))) throw new Error("This address must start with https.");
	const socket = await connect({
		engine: "web",
		host: url.hostname,
		port: Number(url.port || (secure ? 443 : 80)),
		tls: secure ? "verify" : "off",
		timeout,
		ca
	});
	try {
		const content = encoder.encode(body);
		const lines = {
			Host: url.host,
			Accept: "*/*",
			"Accept-Encoding": "identity",
			Connection: "close",
			...method === "POST" ? { "Content-Length": String(content.length) } : {},
			...headers
		};
		const head = `${method} ${url.pathname}${url.search} HTTP/1.1\r\n${Object.entries(lines).map(([name, value]) => `${name}: ${value.replace(/[\r\n]/g, "")}\r\n`).join("")}\r\n`;
		await socket.write(encoder.encode(head));
		for (let at = 0; at < content.length; at += 1e6) await socket.write(content.subarray(at, at + 1e6));
		let room = /* @__PURE__ */ new Uint8Array(65536);
		let data = room.subarray(0, 0);
		const more = async () => {
			const chunk = await socket.read();
			if (!chunk) return false;
			const size = data.length + chunk.length;
			if (size > room.length) {
				const next = new Uint8Array(Math.max(size, room.length * 2));
				next.set(data);
				room = next;
			}
			room.set(chunk, data.length);
			data = room.subarray(0, size);
			if (data.length > MAX) throw new Error("The reply is too large.");
			return true;
		};
		const until = async (mark, from) => {
			const bytes = encoder.encode(mark);
			for (;;) {
				for (let at = data.indexOf(bytes[0], from); at >= 0; at = data.indexOf(bytes[0], at + 1)) if (bytes.every((byte, i) => data[at + i] === byte)) return at;
				if (!await more()) throw new Error("The reply ended too early.");
			}
		};
		const end = await until("\r\n\r\n", 0);
		const [first, ...rest] = decoder.decode(data.subarray(0, end)).split("\r\n");
		const status = Number(/^HTTP\/1\.\d (\d{3})/.exec(first)?.[1]);
		if (!status) throw new Error("The reply was not a web reply.");
		const header = (name) => rest.find((line) => line.toLowerCase().startsWith(name + ":"))?.slice(name.length + 1).trim() ?? "";
		const cookies = rest.filter((line) => /^set-cookie:/i.test(line)).map((line) => line.slice(11).split(";")[0].trim()).filter((line) => line.includes("="));
		let at = end + 4;
		if (/chunked/i.test(header("transfer-encoding"))) {
			const parts = [];
			for (;;) {
				const line = await until("\r\n", at);
				const size = parseInt(decoder.decode(data.subarray(at, line)), 16);
				if (!Number.isFinite(size)) throw new Error("The reply could not be read.");
				if (!size) break;
				while (data.length < line + 2 + size + 2) if (!await more()) throw new Error("The reply ended too early.");
				parts.push(data.slice(line + 2, line + 2 + size));
				at = line + 2 + size + 2;
			}
			const whole = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
			parts.reduce((to, part) => {
				whole.set(part, to);
				return to + part.length;
			}, 0);
			return {
				status,
				cookies,
				body: decoder.decode(whole)
			};
		}
		const size = header("content-length") ? Number(header("content-length")) : 1e400;
		while (data.length < at + size && await more());
		if (Number.isFinite(size) && data.length < at + size) throw new Error("The reply ended too early.");
		return {
			status,
			cookies,
			body: decoder.decode(data.subarray(at, Math.min(data.length, at + size)))
		};
	} finally {
		await socket.close().catch(() => void 0);
	}
}
// src/calls/outside.ts
var none = () => {
	throw new Error("Not available on this device.");
};
var given = {
	engine: null,
	host: null,
	connect: none,
	files: {
		list: async () => [],
		write: none,
		read: none,
		remove: none,
		where: ""
	},
	secrets: {
		get: async () => null,
		set: none
	},
	pickOld: null,
	device: "This device",
	kind: "browser"
};
var provide = (parts) => {
	Object.assign(given, parts);
};
var outside = {
	get engine() {
		if (!given.engine) throw new UserError("This device cannot do that.");
		return given.engine;
	},
	get host() {
		return given.host;
	},
	get connect() {
		return given.connect;
	},
	get files() {
		return given.files;
	},
	get secrets() {
		return given.secrets;
	},
	get pickOld() {
		return given.pickOld;
	},
	get device() {
		return given.device;
	},
	get kind() {
		return given.kind;
	},
	http: (address, options) => http(given.connect, address, options)
};
// src/core/privacy.ts
/** A number that was shown on request stays visible this long. */
var OPEN_FOR = 9e5;
var opened = (c, id) => c.can("clients.reveal") && Date.now() - (c.shown.get(id) ?? 0) < OPEN_FOR;
/** all: everything. name: only the name. none: not even that. */
function level(c, id, job) {
	if (!id || c.can("clients.contact")) return "all";
	if (job && c.can("clients.own") && job.technician === c.user.username && !CLOSED.includes(job.status)) return "all";
	return opened(c, id) ? "all" : c.can("clients.names") ? "name" : "none";
}
var mask = (phone) => {
	const digits = String(phone ?? "").replace(/\D/g, "");
	return digits.length > 5 ? `•••••• ${digits.slice(-3)}` : digits ? "••••" : "";
};
/** The row without what this person may not see. `veiled` tells the page, `dial` is a number that may be called. */
function veil(c, source, id, { job, name = "name", phone = "phone", rest = ["email", "address"] } = {}) {
	const seen = level(c, id, job);
	const row = {
		...source,
		veiled: seen === "all" ? "" : seen,
		dial: source[phone] ?? ""
	};
	if (seen === "all") return row;
	if (seen === "none" && name in row) row[name] = `Customer ${shortId(id)}`;
	row.dial = "";
	row[phone] = mask(row[phone]);
	for (const key of rest) if (key in row) row[key] = "";
	return row;
}
/** The customer on a sale or a challan is typed text, without a link to a contact. Whoever wrote it may read it. */
var hushed = (c, row) => c.can("clients.names") || !row.customer_name || row.created_by === c.user.username ? row : {
	...row,
	customer_name: "Customer"
};
/** What to search in such names. Without the right to see them, nothing is found by them either. */
var nameLike = (c, typed) => c.can("clients.names") ? like(typed) : "";
/** SQL for the digits of a phone number, whatever was typed between them. */
var digitsOf = (column) => `REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(${column},' ',''),'-',''),'+',''),'(',''),')','')`;
/** A customer that is found by the complete phone number. */
async function byPhone(c, typed) {
	const key = phoneKey(typed);
	return key.length < 7 ? null : c.db.one(`SELECT * FROM customers WHERE ${digitsOf("phone")} LIKE ? LIMIT 1`, [`%${key}`]);
}
var shownToday = (c) => c.db.value("SELECT COUNT(*) FROM activity_log WHERE username=? AND action='Showed phone and address' AND created_at LIKE ?", [c.user.username, `${c.today()}%`]);
// src/core/stock.ts
var PLACES = {
	godown: "Godown",
	office: "Office"
};
/** Removes stock. The check and the change are one statement, so two people cannot sell the last item. */
async function take(c, product, count, place) {
	if (!Object.hasOwn(PLACES, place)) throw new UserError("Choose Godown or Office for each item.");
	const found = await c.db.one("SELECT * FROM products WHERE id=?", [product]);
	if (!found) throw new UserError("That product no longer exists. Pick it again.");
	const column = `${place}_qty`;
	const { changes } = await c.db.run(`UPDATE products SET ${column}=${column}-?, quantity=godown_qty+office_qty-?, version=version+1, updated_at=? WHERE id=? AND ${column}>=?`, [
		count,
		count,
		c.now(),
		product,
		count
	]);
	if (!changes) throw new UserError(`Not enough stock: ${found.item_name} has ${found[column]} in ${PLACES[place]}.`);
	return found;
}
async function putBack(c, product, count, place) {
	const column = `${place === "office" ? "office" : "godown"}_qty`;
	await c.db.run(`UPDATE products SET ${column}=${column}+?, quantity=godown_qty+office_qty+?, version=version+1, updated_at=? WHERE id=?`, [
		count,
		count,
		c.now(),
		product
	]);
}
/** Where to take a product from, if nobody said. */
var placeFor = (product, count = 1) => product.office_qty >= count || product.godown_qty <= 0 ? "office" : "godown";
/** The product rows of the sale, challan and cashbook forms. */
function readGoods(rows) {
	return (Array.isArray(rows) ? rows : []).filter((row) => row?.product || text$1(row?.name)).map((row) => {
		if (!Number.isInteger(row.product)) throw new UserError(`Pick “${text$1(row.name)}” from the product list.`);
		return {
			product: row.product,
			count: whole(row.qty, "Quantity", { low: 1 }),
			place: text$1(row.place)
		};
	});
}
// src/core/jobs.ts
var PRIORITIES = [
	"Normal",
	"High",
	"Urgent"
];
var MODES = [
	"At our location",
	"On site",
	"Remote",
	"Other"
];
/** Lines that belong to a cancelled item are left out of the bill everywhere. */
var SUBTOTAL = `(SELECT COALESCE(SUM(e.quantity*e.unit_price),0) FROM estimates e WHERE e.job_id=sj.id AND NOT EXISTS(
  SELECT 1 FROM job_printers x WHERE x.job_id=sj.id AND x.sort_order=e.printer_index AND x.printer_status='Cancelled'))`;
var TOTAL = `ROUND((${SUBTOTAL}-COALESCE(sj.discount,0))*(1+COALESCE(sj.gst_percent,0)/100.0),2)`;
var RECEIVED = `(SELECT ROUND(COALESCE(SUM(CASE WHEN c2.direction='in' THEN c2.amount ELSE -c2.amount END),0),2) FROM cashbook c2
  WHERE c2.source_ref=sj.job_number AND c2.source_ref<>'' AND c2.source<>'credit')`;
var SELECT_JOBS = `SELECT sj.*, c.name AS customer_name, c.phone AS customer_phone, c.email AS customer_email, c.address AS customer_address,
  ${SUBTOTAL} AS subtotal, ${TOTAL} AS total, ${RECEIVED} AS received FROM service_jobs sj LEFT JOIN customers c ON c.id=sj.customer_id`;
var OWN = "(sj.technician=? OR sj.created_by=?)";
/** SQL that limits a query to the jobs this person may see: those of their locations, and always their own. */
function reach(c) {
	const [own, here] = [[c.user.username, c.user.username], within$1(c, "sj.place_id")];
	return !c.can("service.all") ? [OWN, own] : here === "1=1" ? ["1=1", []] : [`(${here} OR ${OWN})`, own];
}
/** The same for a list, which only shows the location that was chosen on the screen. */
function scope(c) {
	const [where, params] = reach(c);
	return [`${where} AND ${chosen(c, "sj.place_id")}`, params];
}
var isMine = (c, job) => [job.technician, job.created_by].includes(c.user.username);
var mayOpen = (c, job) => isMine(c, job) || c.can("service.all") && mayAt(c, job.place_id);
/** A job without the customer details and prices that this person may not see. */
function veilJob(c, row) {
	const out = veil(c, row, row.customer_id, {
		job: row,
		name: "customer_name",
		phone: "customer_phone",
		rest: [
			"customer_email",
			"customer_address",
			"site"
		]
	});
	out.place = placeName(c, row.place_id);
	if (!c.can("service.amounts")) {
		for (const key of [
			"subtotal",
			"total",
			"received",
			"discount",
			"gst_percent"
		]) if (key in out) out[key] = null;
	}
	return out;
}
var jobRows = async (c, sql, params = []) => (await c.db.all(sql, params)).map((row) => veilJob(c, row));
/** The job as it is in the books, for rules. Pages get it through veilJob. */
async function rawJob(c, id) {
	const [where, params] = reach(c);
	return c.db.one(`${SELECT_JOBS} WHERE sj.id=? AND ${where}`, [id, ...params]);
}
function closedLongAgo(c, job) {
	if (!CLOSED.includes(job.status)) return false;
	const at = day(job.closed_at || job.actual_completion || job.received_date);
	return !at || daysBetween(at, c.today()) > 7;
}
var canEdit = (c, job) => (c.can("service.edit_all") || c.can("service.edit") && isMine(c, job)) && (c.can("service.old") || !closedLongAgo(c, job));
function requireEdit(c, job) {
	if (canEdit(c, job)) return;
	if (closedLongAgo(c, job) && (c.can("service.edit_all") || isMine(c, job))) throw new UserError("This job closed more than 7 days ago. Ask someone who can edit old jobs.");
	throw new UserError("You can only change your own jobs.", "denied");
}
async function itemsOf(c, job) {
	let rows = await c.db.all("SELECT * FROM job_printers WHERE job_id=? ORDER BY sort_order,id", [job.id]);
	if (!rows.length && (job.printer_brand || job.printer_model || job.serial_number)) rows = [{
		printer_brand: job.printer_brand,
		printer_model: job.printer_model,
		printer_eta: "",
		serial_number: job.serial_number,
		sort_order: 0,
		printer_status: DONE.includes(job.status) ? "Completed" : job.status === "Cancelled" ? UNDONE : "In Progress",
		asset_id: null,
		kind: "",
		data: "",
		checks: ""
	}];
	return Promise.all(rows.map(async (row) => {
		const [asset, kind, data] = [
			await getAsset(c, row.asset_id),
			kindOf(c, row.kind),
			json(row.data, {})
		];
		return {
			...row,
			kind: kind.key,
			kind_name: kind.name,
			state: say(row.printer_status),
			serial_label: kind.serial_label,
			name: itemName(c, row),
			data,
			checks: json(row.checks, []),
			asset_data: asset?.data ?? {},
			details: [...shown(kind, asset?.data ?? {}, "asset"), ...shown(kind, data, "visit")]
		};
	}));
}
var linesOf = (c, id) => c.db.all("SELECT * FROM estimates WHERE job_id=? ORDER BY sort_order,id", [id]);
function itemName(c, item) {
	const name = `${item.printer_brand ?? ""} ${item.printer_model ?? ""}`.trim() || kindOf(c, item.kind).name;
	return item.serial_number ? `${name} (${item.serial_number})` : name;
}
/** When the work was done, and when the job was closed. From Repaired to Closed the work was done earlier. */
function stamps(c, job, status) {
	const at = (states, old) => !states.includes(status) ? "" : job && states.includes(job.status) && old ? String(old) : c.now().slice(0, 16);
	return {
		actual_completion: at([...DONE, UNDONE], job?.actual_completion),
		closed_at: at(CLOSED, job?.closed_at)
	};
}
/** Changes the status of a job, with everything that follows from it. Items that were cancelled stay cancelled. */
async function setStatus(c, job, status) {
	const { actual_completion, closed_at } = stamps(c, job, status);
	await c.db.run("UPDATE service_jobs SET status=?, actual_completion=?, closed_at=?, updated_at=?, version=version+1 WHERE id=?", [
		status,
		actual_completion,
		closed_at,
		c.now(),
		job.id
	]);
	if (DONE.includes(status)) await c.db.run("UPDATE job_printers SET printer_status='Completed' WHERE job_id=? AND printer_status='In Progress'", [job.id]);
	await afterChange(c, job.id);
}
async function afterChange(c, id, before = []) {
	await settleStock(c, id, before);
	await afterJob(c, id);
}
/** Parts leave the stock when the work is done. They come back when it is opened again, or when the line is changed or cancelled.
*  `before`: the estimate lines before they were saved. */
async function settleStock(c, id, before = []) {
	const status = await c.db.value("SELECT status FROM service_jobs WHERE id=?", [id]);
	const off = (await c.db.all("SELECT sort_order FROM job_printers WHERE job_id=? AND printer_status='Cancelled'", [id])).map((row) => row.sort_order);
	const old = new Map(before.filter((row) => row.taken).map((row) => [row.id, row]));
	for (const line of await c.db.all("SELECT * FROM estimates WHERE job_id=?", [id])) {
		const was = old.get(line.id) ?? line;
		old.delete(line.id);
		let taken = line.taken || 0;
		const want = DONE.includes(status) && line.product_id && !off.includes(line.printer_index) ? Math.trunc(line.quantity) : 0;
		if (taken && (was.product_id !== line.product_id || was.stock_source !== line.stock_source)) {
			await putBack(c, was.product_id, taken, was.stock_source);
			taken = 0;
		}
		if (want > taken) await take(c, line.product_id, want - taken, line.stock_source);
		else if (want < taken) await putBack(c, line.product_id, taken - want, line.stock_source);
		if (want !== (line.taken || 0)) await c.db.run("UPDATE estimates SET taken=? WHERE id=?", [want, line.id]);
	}
	for (const line of old.values()) await putBack(c, line.product_id, line.taken, line.stock_source);
}
/** The number of the location, or else of the shop. */
var phoneOf = (c, job) => c.places.find((one) => one.id === placeOf$1(c, job.place_id))?.phone || c.cfg.company_phone;
/** Job timestamps use the shop's local clock. Older records may only have intake dates. */
function newlyCreated(c, job) {
	const clock = (value) => {
		const date = String(value ?? "").trim().replace(" ", "T");
		return Date.parse(date.length === 10 ? `${date}T00:00:00Z` : /(?:Z|[+-]\d\d:?\d\d)$/i.test(date) ? date : `${date}Z`);
	};
	const created = clock(job.created_at);
	const received = clock(`${job.received_date ?? ""} ${job.received_time || "00:00"}`);
	const age = clock(c.now()) - (Number.isFinite(created) ? created : received);
	return age >= 0 && age < 864e5;
}
/** Renders a job template for the share dialog and its Settings preview. */
function jobMessage(c, key, job, items, lines) {
	const what = items.filter((item) => item.printer_status !== "Cancelled").map((item) => item.name).join(", ") || job.title || "job";
	const due = round((job.total ?? 0) - (job.received ?? 0));
	const phone = phoneOf(c, job);
	const date = nice(job.estimated_completion);
	const values = {
		name: job.veiled === "none" ? "customer" : job.customer_name || "customer",
		item: what,
		job: job.job_number,
		date: date || "soon",
		phone,
		balance: c.can("service.amounts") && due > 0 ? `Balance to pay: ${c.money(due)}.` : "",
		status: job.status === "Cancelled" ? "Closed, not repaired" : job.status,
		expected: job.status === STATUSES[0] && date ? `Expected by: ${date}` : "",
		questions: phone ? `Questions? Call ${phone}` : ""
	};
	const text = fill(c, key, values);
	if (key === "msg_received") return `${text}\n\n${shareText(c, job, items, lines)}`;
	if (key !== "msg_done") return text;
	const review = c.cfg.review_link.trim();
	const thanks = job.status === "Cancelled" ? `Hello ${values.name}, thank you for choosing ${c.cfg.company}. Job ${values.job} has been closed without a repair.` : text;
	const feedback = review ? `Please share your feedback: ${review}` : "Please reply to this message with your feedback.";
	return review && thanks.includes(review) ? thanks : `${thanks}\n\n${feedback}`;
}
/** Ready-made texts: [name, text]. `job` has been through veilJob. */
function messages(c, job, items, lines) {
	const received = ["Job received and details", jobMessage(c, "msg_received", job, items, lines)];
	const status = ["Job status", jobMessage(c, "msg_status", job, items, lines)];
	const ready = ["It is ready", jobMessage(c, "msg_ready", job, items, lines)];
	const thanks = ["Thank you and feedback", jobMessage(c, "msg_done", job, items, lines)];
	const choices = [
		status,
		received,
		ready,
		thanks
	];
	let preferred = status;
	if (job.status === STATUSES[0]) {
		if (newlyCreated(c, job)) preferred = received;
		if (items.length > 1 && items.some((item) => item.printer_status === "Completed")) choices.push(["Partly done", partText(c, job, items)]);
	} else if (job.status === "Repaired") preferred = ready;
	else if (CLOSED.includes(job.status)) preferred = thanks;
	const alternatives = choices.filter((choice) => choice !== preferred && !(choice === ready && job.status === "Cancelled"));
	return [
		preferred,
		...alternatives,
		["Job details", shareText(c, job, items, lines)],
		["For the technician", staffText(job, items)]
	];
}
var partText = (c, job, items) => [
	`*${c.cfg.company}*`,
	`Update on job *${job.job_number}*`,
	"",
	...items.map((item) => `• ${item.name}: ${item.state}${item.printer_eta && item.printer_status === "In Progress" ? `, expected ${nice(item.printer_eta)}` : ""}`)
].join("\n");
var visitText = (job) => `Visit: ${nice(job.visit_date)} ${job.visit_time ?? ""}`.trimEnd();
function staffText(job, items) {
	const facts = [
		["Service", "title"],
		["Problem", "problem_description"],
		["Notes", "notes"],
		["Customer", "customer_name"],
		["Phone", "dial"],
		["Address", "site"]
	];
	return [
		`*${job.job_number}* · ${job.priority || "Normal"}`,
		...items.map((item) => item.name),
		...facts.filter(([, key]) => job[key]).map(([label, key]) => `${label}: ${job[key]}`),
		...job.visit_date ? [visitText(job)] : []
	].join("\n");
}
function shareText(c, job, items, lines) {
	const out = [
		`*${c.cfg.company}*`,
		`Service job *${job.job_number}*`,
		""
	];
	if (job.customer_name && job.veiled !== "none") out.push(`Customer: ${job.customer_name}`);
	if (job.title) out.push(`Service: ${job.title}`);
	if (job.place) out.push(`At: ${job.place}`);
	const many = items.length > 1;
	items.forEach((item, i) => out.push(`${item.kind_name}${many ? ` ${i + 1}` : ""}: ${item.name}${many ? ` - ${item.state}` : ""}`));
	if (job.problem_description) out.push(`Problem: ${job.problem_description}`);
	out.push(`Status: *${job.status === "Cancelled" ? "Closed, not repaired" : job.status}*`);
	if (job.status === STATUSES[0]) {
		if (job.visit_date) out.push(visitText(job));
		if (job.estimated_completion) out.push(`Expected by: ${nice(job.estimated_completion)}`);
	}
	if (job.outcome) out.push(`Work done: ${job.outcome}`);
	if (c.can("service.amounts") && lines.length && job.status !== "Cancelled") {
		const cancelled = items.filter((item) => item.printer_status === "Cancelled").map((item) => item.sort_order);
		out.push("", ...lines.filter((line) => !cancelled.includes(line.printer_index)).map((line) => `• ${line.item_description} × ${qty(line.quantity)} = ${c.money(line.quantity * line.unit_price)}`));
		if (job.discount) out.push(`Discount: -${c.money(job.discount)}`);
		if (job.gst_percent) out.push(`${c.cfg.tax_name} ${qty(job.gst_percent)}%`);
		out.push(`*Total: ${c.money(job.total)}*`);
		if (job.received) out.push(`Received: ${c.money(job.received)}`, `Balance: ${c.money(job.total - job.received)}`);
	}
	if (phoneOf(c, job)) out.push("", `Questions? Call ${phoneOf(c, job)}`);
	return out.join("\n");
}
// src/calls/reports.ts
var reports_exports = /* @__PURE__ */ __exportAll({
	ALL_SHEETS: () => ALL_SHEETS,
	buildSheets: () => buildSheets,
	excel: () => excel,
	reports: () => reports,
	sheetFile: () => sheetFile
});
var sheetFile = (name, sheets) => ({
	name: `${name}.xlsx`,
	sheets: sheets.map(([title, head, rows]) => [
		title,
		head,
		rows.map((row) => Object.values(row))
	])
});
/** [name, the date column, headings, query] */
var SHEETS = {
	service: [
		"Service jobs",
		"sj.received_date",
		[
			"Job",
			"Customer",
			"Phone",
			"Service",
			"Brand",
			"Model",
			"Serial",
			"Problem",
			"Status",
			"Priority",
			"Technician",
			"Received",
			"Expected",
			"Repaired on",
			"Subtotal",
			"Discount",
			"Tax %",
			"Total",
			"Received amount",
			"Work done",
			"Notes",
			"Closed on",
			"Location"
		],
		`SELECT sj.job_number,c.name,c.phone,sj.title,sj.printer_brand,sj.printer_model,sj.serial_number,sj.problem_description,CASE sj.status WHEN 'Cancelled' THEN 'Closed, not repaired' ELSE sj.status END,sj.priority,sj.technician,sj.received_date,sj.estimated_completion,sj.actual_completion,${SUBTOTAL},sj.discount,sj.gst_percent,${TOTAL},${RECEIVED},sj.outcome,sj.notes,sj.closed_at,{place}
     FROM service_jobs sj LEFT JOIN customers c ON c.id=sj.customer_id WHERE {when} ORDER BY sj.created_at,sj.id`
	],
	parts: [
		"Parts used",
		"sj.actual_completion",
		[
			"Date",
			"Job",
			"Part",
			"Quantity",
			"From",
			"Technician",
			"Price",
			"Amount",
			"Location"
		],
		`SELECT substr(sj.actual_completion,1,10),sj.job_number,e.item_description,e.quantity,CASE WHEN e.taken>0 THEN e.stock_source ELSE '' END,sj.technician,e.unit_price,e.quantity*e.unit_price,{place}
     FROM estimates e JOIN service_jobs sj ON sj.id=e.job_id WHERE (e.part=1 OR e.product_id IS NOT NULL) AND sj.status IN ${DONE_SQL} AND {when} ORDER BY sj.actual_completion,e.id`
	],
	contacts: [
		"Contacts",
		null,
		[
			"Name",
			"Phone",
			"Email",
			"Address",
			"Notes",
			"Added"
		],
		"SELECT name,phone,email,address,notes,created_at FROM customers ORDER BY name COLLATE NOCASE"
	],
	devices: [
		"Customer items",
		null,
		[
			"Kind",
			"Brand",
			"Model",
			"Number",
			"Details",
			"Customer",
			"Phone",
			"Jobs",
			"Added"
		],
		"SELECT a.kind,a.brand,a.model,a.serial,a.data,c.name,c.phone,(SELECT COUNT(DISTINCT job_id) FROM job_printers WHERE asset_id=a.id) AS jobs,a.created_at FROM assets a LEFT JOIN customers c ON c.id=a.customer_id ORDER BY a.kind,c.name,a.id"
	],
	reminders: [
		"Reminders",
		"r.due_date",
		[
			"Due",
			"Reminder",
			"Brand",
			"Model",
			"Number",
			"Customer",
			"Phone",
			"Status",
			"Times sent",
			"Last sent",
			"Note"
		],
		"SELECT r.due_date,r.title,a.brand,a.model,a.serial,c.name,c.phone,r.status,r.sent_count,r.last_sent,r.notes FROM reminders r LEFT JOIN customers c ON c.id=r.customer_id LEFT JOIN assets a ON a.id=r.asset_id WHERE {when} ORDER BY r.due_date,r.id"
	],
	inventory: [
		"Inventory",
		null,
		[
			"Category",
			"Sub Category",
			"Item Name",
			"Godown Qty",
			"Office Qty",
			"Total Qty",
			"Low Stock Threshold",
			"Updated"
		],
		"SELECT category,sub_category,item_name,godown_qty,office_qty,quantity,low_stock_threshold,updated_at FROM products ORDER BY category,item_name"
	],
	sales: [
		"Sales",
		"s.sale_date",
		[
			"Sale",
			"Date",
			"Customer",
			"Item",
			"Category",
			"Quantity",
			"From",
			"Sale amount",
			"Made by",
			"Notes",
			"Location"
		],
		"SELECT s.id,s.sale_date,s.customer_name,i.item_name,i.category,i.quantity,i.stock_source,s.amount,s.created_by,s.notes,{place} FROM sales s JOIN sale_items i ON i.sale_id=s.id WHERE {when} ORDER BY s.sale_date,s.id"
	],
	challan: [
		"Challans",
		"c.created_at",
		[
			"Challan",
			"Customer",
			"Created",
			"Created by",
			"State",
			"Item",
			"Category",
			"Quantity",
			"Item date",
			"Added by",
			"Location"
		],
		"SELECT c.challan_number,c.customer_name,c.created_at,c.created_by,CASE c.closed WHEN 1 THEN 'Closed' ELSE 'Open' END,i.item_name,i.category,i.quantity,i.item_date,i.added_by,{place} FROM challans c LEFT JOIN challan_items i ON i.challan_id=c.id WHERE {when} ORDER BY c.created_at,c.id,i.item_date,i.id"
	],
	cashbook: [
		"Cashbook",
		"entry_date",
		[
			"Date",
			"Description",
			"In",
			"Out",
			"Type",
			"Job",
			"Credit party",
			"Added by",
			"Location"
		],
		"SELECT entry_date,description,CASE direction WHEN 'in' THEN amount END,CASE direction WHEN 'out' THEN amount END,source,source_ref,credit_party,created_by,{place} FROM cashbook WHERE {when} ORDER BY entry_date,created_at,id"
	],
	cheque: [
		"Cheques",
		"entry_date",
		[
			"Cheque date",
			"Number",
			"Name",
			"Amount",
			"Status",
			"Entered",
			"Entered by",
			"Updated by",
			"Updated at",
			"Location"
		],
		"SELECT cheque_date,cheque_number,payor_name,amount,status,entry_date,created_by,confirmed_by,confirmed_at,{place} FROM cheques WHERE {when} ORDER BY created_at,id"
	],
	attendance: [
		"Attendance",
		"work_date",
		[
			"Date",
			"User",
			"In",
			"Out",
			"Status",
			"Late (min)",
			"Worked (min)",
			"Shift",
			"Place in",
			"Metres from shop in",
			"Latitude in",
			"Longitude in",
			"Place out",
			"Metres from shop out",
			"Latitude out",
			"Longitude out",
			"Note"
		],
		"SELECT work_date,username,check_in_time,check_out_time,status,delay_minutes,work_duration_minutes,shift_no,in_place,in_dist,check_in_lat,check_in_lon,out_place,out_dist,out_lat,out_lon,admin_note FROM attendance WHERE {when} ORDER BY work_date,username"
	],
	pay: [
		"Payslips",
		"p.month",
		[
			"Month",
			"User",
			"Paid out",
			"Paid on",
			"Paid by",
			"Finished by"
		],
		"SELECT p.month,u.username,p.net,p.paid_on,p.paid_by,p.created_by FROM payslips p LEFT JOIN users u ON u.id=p.user_id WHERE {when} ORDER BY p.month,u.username"
	]
};
var ALL_SHEETS = Object.keys(SHEETS);
/** The column that says at which location something happened. */
var PLACED = {
	service: "sj.place_id",
	parts: "sj.place_id",
	sales: "s.place_id",
	challan: "c.place_id",
	cashbook: "place_id",
	cheque: "place_id"
};
/** Columns of the customer list, and the right that shows them. */
var PRIVATE = {
	Phone: "clients.contact",
	Customer: "clients.names"
};
/** Only sheets for screens that this person can already open in full. */
var allowed = (c) => ALL_SHEETS.filter((key) => c.can({
	attendance: "attendance.manage",
	service: "service.all",
	parts: "service.all",
	devices: "contacts.view",
	pay: "attendance.pay"
}[key] ?? `${key}.view`) && (key !== "contacts" || c.can("clients.contact")));
async function buildSheets(c, keys, from, to) {
	const sheets = [];
	for (const key of keys) {
		const [title, column, head, sql] = SHEETS[key];
		const [wheres, params] = [["1=1"], []];
		if (column && from) {
			wheres.push(`substr(${column},1,10)>=?`);
			params.push(key === "pay" ? from.slice(0, 7) : from);
		}
		if (column && to) {
			wheres.push(`substr(${column},1,10)<=?`);
			params.push(to);
		}
		const placed = PLACED[key];
		if (placed) wheres.push(shownAt(c, placed));
		const names = head.map((_, i) => `c${i}`);
		let rows = (await c.db.all(`WITH t(${names.join()}) AS (${sql.replace("{when}", wheres.join(" AND ")).replace("{place}", placed ? nameSql(c, placed) : "")}) SELECT * FROM t`, params)).map((row) => names.map((name) => row[name]));
		let keep = head.map((_, i) => i);
		if (placed && c.places.length < 2) keep.pop();
		if (key === "service" && !c.can("service.amounts")) keep = keep.filter((i) => i < 14 || i > 18);
		if (key === "parts" && !c.can("service.amounts")) keep = keep.filter((i) => i < 6 || i > 7);
		if ([
			"service",
			"devices",
			"reminders",
			"sales",
			"challan"
		].includes(key)) keep = keep.filter((i) => !PRIVATE[head[i]] || c.can(PRIVATE[head[i]]));
		if (key === "devices") rows = rows.map((row) => {
			const kind = kindOf(c, String(row[0]));
			return [
				kind.name,
				...row.slice(1, 4),
				shown(kind, json(row[4], {})).map(([label, value]) => `${label}: ${value}`).join(", "),
				...row.slice(5)
			];
		});
		sheets.push([
			title,
			keep.map((i) => head[i]),
			rows.map((row) => keep.map((i) => row[i] ?? ""))
		]);
	}
	return {
		name: `${c.cfg.company.replace(/[^\p{L}\p{N}]+/gu, "-").replace(/^-+|-+$/g, "") || "Ease"}_${from || "all"}_to_${to || c.today()}.xlsx`,
		sheets
	};
}
var excel = save(["reports.export"], async (c, a) => {
	const picked = allowed(c).filter((key) => (a.sheets ?? []).includes(key));
	if (!picked.length) throw new UserError("Choose at least one kind of record to download.");
	const file = await buildSheets(c, picked, day(a.from) ?? "", day(a.to) ?? "");
	await c.log("Downloaded Excel", "Reports", picked.map((key) => SHEETS[key][0]).join(", "));
	return file;
});
var PERIODS = {
	week: "This week",
	month: "This month",
	quarter: "This quarter",
	year: "This year"
};
function startOf(today, period) {
	if (period === "week") return addDays(today, -weekday(today));
	const month = Number(today.slice(5, 7));
	return period === "year" ? `${today.slice(0, 4)}-01-01` : period === "quarter" ? `${today.slice(0, 5)}${String(Math.floor((month - 1) / 3) * 3 + 1).padStart(2, "0")}-01` : `${today.slice(0, 7)}-01`;
}
var reports = read(["reports.view", "reports.export"], async (c, a) => {
	const period = a.period in PERIODS ? a.period : "month";
	const month = isMonth(a.month) ? a.month : c.today().slice(0, 7);
	let work = [];
	const people = /* @__PURE__ */ new Map();
	if (c.can("reports.view")) {
		const items = (extra = "") => `(SELECT COUNT(*) FROM job_printers p WHERE p.job_id=sj.id${extra})`;
		work = await c.db.all(`SELECT sj.technician AS name, COUNT(*) AS total, SUM(sj.status IN ${DONE_SQL}) AS done, SUM(sj.status NOT IN ${CLOSED_SQL}) AS open, SUM(sj.status='Cancelled') AS cancelled, SUM(MAX(1,${items()})) AS items,
      SUM(CASE WHEN ${items()}=0 THEN sj.status IN ${DONE_SQL} ELSE ${items(" AND p.printer_status='Completed'")} END) AS items_done, SUM(CASE WHEN sj.status='Cancelled' THEN 0 ELSE ${TOTAL} END) AS billed, SUM(${RECEIVED}) AS received
      FROM service_jobs sj WHERE sj.received_date>=? AND COALESCE(sj.technician,'')<>'' AND ${shownAt(c, "sj.place_id")} GROUP BY sj.technician ORDER BY done DESC, total DESC`, [startOf(c.today(), period)]);
		const put = (name, values) => people.set(name, {
			sales: 0,
			units: 0,
			jobs: 0,
			done: 0,
			days: 0,
			late: 0,
			...people.get(name),
			...values
		});
		for (const row of await c.db.all(`SELECT s.created_by AS n, COUNT(DISTINCT s.id) AS sales, SUM(i.quantity) AS units FROM sales s JOIN sale_items i ON i.sale_id=s.id WHERE s.sale_date LIKE ? AND ${shownAt(c, "s.place_id")} GROUP BY 1`, [`${month}%`])) put(row.n, {
			sales: row.sales,
			units: row.units
		});
		for (const row of await c.db.all(`SELECT technician AS n, COUNT(*) AS jobs, SUM(status IN ${DONE_SQL}) AS done FROM service_jobs WHERE COALESCE(technician,'')<>'' AND (received_date LIKE ? OR actual_completion LIKE ?) AND ${shownAt(c, "place_id")} GROUP BY 1`, [`${month}%`, `${month}%`])) put(row.n, {
			jobs: row.jobs,
			done: row.done
		});
		for (const row of await c.db.all("SELECT username AS n, SUM(status<>'absent') AS days, SUM(delay_minutes>0) AS late FROM attendance WHERE work_date LIKE ? GROUP BY 1", [`${month}%`])) put(row.n, {
			days: row.days,
			late: row.late
		});
	}
	return {
		period,
		periods: PERIODS,
		work: c.can("service.amounts") ? work : work.map((row) => ({
			...row,
			billed: null,
			received: null
		})),
		people: [...people].sort(([x], [y]) => x.localeCompare(y)).map(([name, row]) => ({
			name,
			...row
		})),
		month,
		title: monthName(month),
		before: lastMonth(month),
		later: nextMonth(month),
		current: c.today().slice(0, 7),
		see: c.can("reports.view"),
		sheets: c.can("reports.export") ? allowed(c).map((key) => ({
			key,
			name: SHEETS[key][0]
		})) : [],
		first: `${c.today().slice(0, 7)}-01`,
		today: c.today()
	};
});
// src/calls/backup.ts
var backup_exports = /* @__PURE__ */ __exportAll({
	backupDelete: () => backupDelete,
	backupEmail: () => backupEmail,
	backupFile: () => backupFile,
	backupImport: () => backupImport,
	backupMake: () => backupMake,
	backupPlan: () => backupPlan,
	backupRestore: () => backupRestore,
	backups: () => backups,
	fromBase64: () => fromBase64,
	hidePassword: () => hidePassword,
	makeBackup: () => makeBackup,
	runDue: () => runDue,
	sendTo: () => sendTo,
	toBase64: () => toBase64
});
/** Sign-ins and what belongs to this device alone stay behind, because copies may leave it. */
var LEFT_OUT = [
	"signins",
	"invites",
	"device",
	"sync_state",
	"sync_ids",
	"sync_dirty",
	"sync_ops",
	"sync_base",
	"live"
];
var KINDS = {
	manual: "Made by hand",
	auto: "Daily",
	"before-restore": "Before a restore",
	"before-join": "Before joining",
	"before-clear": "Before clearing stock",
	"before-import": "Before an import"
};
var stream = async (bytes, through) => new Uint8Array(await new Response(new Blob([bytes]).stream().pipeThrough(through)).arrayBuffer());
var tablesOf = async (db) => (await db.all("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name")).map((row) => row.name);
/** Call it inside hold(). Returns the name of the file. */
async function makeBackup(c, kind) {
	const now = c.now();
	const copy = {
		app: "ease-service",
		layout: await c.db.value("PRAGMA user_version"),
		made: now,
		company: c.cfg.company,
		tables: {}
	};
	for (const name of await tablesOf(c.db)) {
		if (LEFT_OUT.includes(name)) continue;
		const columns = (await c.db.all(`PRAGMA table_info(${name})`)).map((row) => row.name);
		copy.tables[name] = {
			columns,
			rows: (await c.db.all(`SELECT * FROM ${name}`)).map((row) => columns.map((column) => row[column]))
		};
	}
	const name = `ease-${now.replace(/\D/g, "").replace(/^(\d{8})/, "$1-")}-${kind}.ease`;
	await outside.files.write(name, await stream(new TextEncoder().encode(JSON.stringify(copy)), new CompressionStream("gzip")));
	const old = (await outside.files.list()).map((file) => file.name).filter((each) => each.endsWith("-auto.ease")).sort().reverse().slice(Math.max(1, Number(c.cfg.backup_keep)));
	for (const each of old) await outside.files.remove(each).catch(() => void 0);
	return name;
}
var goodName = (value) => {
	const name = text$1(value, 80);
	if (!/^ease-[\w-]+\.ease$/.test(name)) throw missing("backup");
	return name;
};
var readCopy = (name) => outside.files.read(name).catch(() => {
	throw missing("backup");
});
async function unpackCopy(bytes) {
	let copy;
	try {
		copy = JSON.parse(new TextDecoder().decode(await stream(bytes, new DecompressionStream("gzip"))));
		if (copy.app !== "ease-service" || !Object.entries(copy.tables).every(([name, { columns, rows }]) => /^\w+$/.test(name) && columns.every((column) => /^\w+$/.test(column)) && Array.isArray(rows))) throw new Error();
	} catch {
		throw new UserError("That is not a backup of Ease Service, or the file is damaged.");
	}
	if (copy.layout > 6) throw new UserError("That backup is from a newer version of this app. Update the app first.");
	return copy;
}
/** Everything in the database file of an earlier version, in the same form as a backup. */
async function readOld(old) {
	const copy = {
		app: "ease-service",
		layout: 0,
		made: "",
		company: "",
		tables: {}
	};
	try {
		for (const { name } of await old.read("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite%'")) {
			if (!/^\w+$/.test(name) || LEFT_OUT.includes(name)) continue;
			const columns = (await old.read(`PRAGMA table_info(${name})`)).map((row) => row.name);
			copy.tables[name] = {
				columns,
				rows: (await old.read(`SELECT * FROM ${name}`)).map((row) => columns.map((column) => {
					const value = row[column];
					return value instanceof Uint8Array ? null : value;
				}))
			};
		}
	} catch {
		throw new UserError("That file could not be read as a database.");
	}
	return copy;
}
var rowsOf = (copy, name) => {
	const table = copy.tables[name];
	return (table?.rows ?? []).map((row) => Object.fromEntries(table.columns.map((column, i) => [column, row[i]])));
};
var COUNTED = [
	"customers",
	"service_jobs",
	"products",
	"sales",
	"challans",
	"cashbook",
	"cheques",
	"attendance",
	"users"
];
async function apart(c) {
	if (await syncStatus(c.db)) throw new UserError("This device shares its data with a database. Disconnect it under Shared database first. Afterwards connect again, and choose to replace the shared data with the data of this device.");
}
/** Replaces all data. Any problem leaves everything as it was. keepMe: this account and the shop's own settings stay, for data of the earlier apps. */
async function load(c, copy, keepMe) {
	const { db } = c;
	if (![
		"users",
		"products",
		"service_jobs"
	].every((name) => name in copy.tables)) throw new UserError("That file does not hold the data of a service shop.");
	await apart(c);
	const [me, cfg, kinds] = [
		c.user,
		{ ...c.cfg },
		c.kinds.filter((kind) => kind.active).map((kind) => kind.key)
	];
	const safety = await makeBackup(c, keepMe ? "before-import" : "before-restore");
	const counts = {};
	await db.run("PRAGMA foreign_keys=OFF");
	try {
		await db.tx(async () => {
			const mine = (await tablesOf(db)).filter((name) => ![
				"device",
				"sync_state",
				"sync_ids"
			].includes(name));
			const block = await db.value("SELECT value FROM sync_state WHERE key='block'");
			for (const name of mine) await db.run(`DELETE FROM ${name}`);
			for (const name of mine) {
				const table = copy.tables[name];
				if (!table || LEFT_OUT.includes(name)) continue;
				const take = (await db.all(`PRAGMA table_info(${name})`)).map((fact) => ({
					...fact,
					at: table.columns.indexOf(fact.name)
				})).filter((fact) => fact.at >= 0);
				const put = `INSERT INTO ${name}(${take.map((fact) => fact.name).join()}) VALUES(${take.map((fact) => fact.notnull ? `COALESCE(?,${fact.dflt_value ?? "''"})` : "?").join()})`;
				for (const row of table.rows) await db.later(put, take.map((fact) => row[fact.at] ?? null));
			}
			if (block !== null) await useBlock(db, Number(block));
			const [first, before3] = ["office_settings" in copy.tables && !("user_groups_def" in copy.tables), !await db.one("SELECT 1 FROM settings WHERE key='shop_layout'")];
			await db.run("PRAGMA user_version=0");
			await migrate(db);
			if (first) await adoptFirst(db, rowsOf(copy, "office_settings")[0] ?? {}, rowsOf(copy, "backup_settings")[0] ?? {});
			if (before3) await toVersion3(db, first);
			if (keepMe) await carryOver(c, me, cfg, kinds);
			await mendLinks(db);
			if (!await db.one("SELECT 1 FROM group_members m JOIN user_groups_def d ON d.id=m.group_id JOIN users u ON u.id=m.user_id WHERE d.key='admins' AND u.active=1")) throw new UserError("That file has no administrator account, so nobody could manage it. Nothing was changed.");
			if (block !== null) await useBlock(db, Number(block));
			for (const name of COUNTED) counts[name] = await db.value(`SELECT COUNT(*) FROM ${name}`);
		});
	} catch (error) {
		if (error instanceof UserError) throw error;
		console.error(error);
		throw new UserError(`That file could not be loaded, and nothing was changed. (${error.message.slice(0, 200)})`);
	} finally {
		await db.run("PRAGMA foreign_keys=ON");
	}
	await c.reload();
	await hidePassword(c);
	return {
		counts,
		safety
	};
}
async function carryOver(c, me, cfg, kinds) {
	const { db } = c;
	const known = await db.one("SELECT id FROM users WHERE username=? COLLATE NOCASE", [me.username]);
	let uid;
	if (known) {
		uid = known.id;
		await db.set("users", {
			password_hash: me.password_hash,
			active: 1,
			is_admin: 1,
			must_change: 0
		}, "id=?", [uid]);
	} else uid = (await db.run("INSERT INTO users(username,full_name,password_hash,is_admin,created_at,active) VALUES(?,?,?,1,?,1)", [
		me.username,
		me.full_name,
		me.password_hash,
		c.now()
	])).id;
	await db.run("INSERT OR IGNORE INTO group_members(group_id,user_id) SELECT id,? FROM user_groups_def WHERE key='admins'", [uid]);
	for (const key of [
		"company",
		"company_phone",
		"company_email",
		"company_address",
		"gstin",
		"asset_label",
		"sharing",
		"job_prefix"
	]) await db.run("INSERT OR REPLACE INTO settings VALUES(?,?)", [key, cfg[key]]);
	for (const user of await db.all("SELECT id,password_hash FROM users WHERE id<>?", [uid])) if (await checkPassword(user.password_hash, "admin123").catch(() => false)) await db.run("UPDATE users SET must_change=1 WHERE id=?", [user.id]);
	for (const key of kinds) await db.run("UPDATE asset_kinds SET active=1 WHERE key=?", [key]);
	if (c.signin) await db.run("INSERT INTO signins VALUES(?,?,?,?,?,?)", [
		c.signin,
		uid,
		c.device,
		c.ip,
		c.now(),
		c.now()
	]);
}
/** Earlier versions kept the password of the email account in the settings. */
async function hidePassword(c) {
	if (!c.cfg.smtp_pass) return;
	await outside.secrets.set("mail", c.cfg.smtp_pass);
	await c.save({ smtp_pass: "" });
}
var summary = (counts) => [
	["jobs", "service_jobs"],
	["customers", "customers"],
	["products", "products"],
	["users", "users"]
].map(([label, key]) => `${counts[key]} ${label}`).join(", ");
var confirmed = (a) => {
	if (text$1(a.confirm).toUpperCase() !== "REPLACE") throw new UserError("Type REPLACE to confirm. This swaps all current data for the data in the file.");
};
var backups = read(["admin"], async (c) => ({
	files: (await outside.files.list()).filter((file) => /^ease-[\w-]+\.ease$/.test(file.name)).map((file) => {
		const [, date, time, kind] = /^ease-(\d{8})-(\d{6})-([\w-]+)\.ease$/.exec(file.name) ?? [];
		return {
			...file,
			kind: KINDS[kind] ?? kind ?? "",
			made: date ? `${date.slice(0, 4)}-${date.slice(4, 6)}-${date.slice(6)} ${time.slice(0, 2)}:${time.slice(2, 4)}` : ""
		};
	}).sort((x, y) => x.name < y.name ? 1 : -1),
	where: outside.files.where,
	old: Boolean(outside.pickOld) && c.via === "here",
	synced: Boolean(await syncStatus(c.db)),
	today: c.today(),
	plan: {
		auto_backup: c.cfg.auto_backup === "1",
		backup_keep: c.cfg.backup_keep,
		email_backup: c.cfg.email_backup,
		smtp_host: c.cfg.smtp_host,
		smtp_port: c.cfg.smtp_port,
		smtp_user: c.cfg.smtp_user,
		smtp_to: c.cfg.smtp_to,
		known: Boolean(await outside.secrets.get("mail").catch(() => null))
	},
	providers: PROVIDERS,
	logs: await c.db.all("SELECT * FROM backup_log ORDER BY id DESC LIMIT 15")
}));
var backupMake = save(["admin"], async (c) => {
	const name = await makeBackup(c, "manual");
	await c.log("Made a backup", "Backup", name);
	return {
		name,
		done: "Backup made. Save a copy on another device too."
	};
});
var toBase64 = (bytes) => {
	let out = "";
	for (let i = 0; i < bytes.length; i += 8190) out += btoa(String.fromCharCode(...bytes.subarray(i, i + 8190)));
	return out;
};
var fromBase64 = (value) => {
	try {
		return Uint8Array.from(atob(String(value ?? "")), (char) => char.charCodeAt(0));
	} catch {
		throw new UserError("That file could not be read.");
	}
};
var backupFile = save(["admin"], async (c, a) => {
	const name = goodName(a.name);
	const bytes = await readCopy(name);
	await c.log("Saved a backup elsewhere", "Backup", name);
	return {
		name,
		data: toBase64(bytes)
	};
});
var backupDelete = save(["admin"], async (c, a) => {
	const name = goodName(a.name);
	await outside.files.remove(name);
	await c.log("Deleted a backup", "Backup", name);
	return { done: "Backup deleted." };
});
/** `name` is a copy on this device, `data` one that was picked. */
var backupRestore = slow(["admin"], async (c, a) => {
	confirmed(a);
	const copy = await unpackCopy(a.name ? await readCopy(goodName(a.name)) : fromBase64(a.data));
	const { counts } = await c.db.hold(async () => {
		const out = await load(c, copy, false);
		await c.log("Restored a backup", "Backup", summary(out.counts));
		return out;
	});
	c.db.changed();
	return { done: `Loaded ${summary(counts)}. Sign in with an account from that backup.` };
});
/** The database of the first app (inventory.db) or of the Flask version (ease.db). */
var backupImport = slow(["admin"], async (c, a) => {
	confirmed(a);
	if (!outside.pickOld || c.via !== "here") throw new UserError("Do this on the device that has the file.");
	await c.db.hold(() => apart(c));
	const old = await outside.pickOld();
	if (!old) return { done: "" };
	let copy;
	try {
		copy = await readOld(old);
	} finally {
		await old.close();
	}
	const { counts, safety } = await c.db.hold(async () => {
		const out = await load(c, copy, true);
		await c.log("Brought in data of an earlier version", "Backup", summary(out.counts));
		return out;
	});
	c.db.changed();
	return { done: `Loaded ${summary(counts)}. What was here before is saved as ${safety}.` };
});
/** Sends over the shop's own mail account. */
async function sendTo(c, to, subject, body, file) {
	const password = await outside.secrets.get("mail");
	if (!c.cfg.smtp_user || !password) throw new UserError("Set up the email account under Settings, Backup first.");
	try {
		const port = Number(c.cfg.smtp_port);
		await sendMail(outside.connect, cleanAccount({
			email: c.cfg.smtp_user,
			password,
			host: c.cfg.smtp_host,
			port: [587, 25].includes(port) ? 465 : port
		}), {
			from: c.cfg.company,
			to: addresses(to),
			subject,
			text: body,
			file
		});
	} catch (error) {
		if (error instanceof MailError) throw new UserError(error.message);
		throw error;
	}
}
var XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
async function emailExcel(c, from, to, by) {
	let [error, name] = ["", ""];
	try {
		if (!c.cfg.smtp_to) throw new UserError("Enter who should get the email first.");
		const file = await c.db.hold(() => buildSheets(c, ALL_SHEETS, from, to));
		name = file.name;
		await sendTo(c, c.cfg.smtp_to, `${c.cfg.company} backup, ${from} to ${to}`, `The attached Excel file covers ${from} to ${to}.`, {
			name,
			type: XLSX,
			bytes: book(file.sheets)
		});
		return c.cfg.smtp_to;
	} catch (problem) {
		error = problem.message;
		throw problem;
	} finally {
		await c.db.hold(() => c.db.add("backup_log", {
			backup_type: "email",
			modules: "all",
			date_range: `${from} to ${to}`,
			destination: "email",
			email_sent_to: error ? "" : c.cfg.smtp_to,
			filename: name,
			status: error ? "error" : "ok",
			error,
			triggered_by: by,
			created_at: c.now()
		}));
	}
}
var backupEmail = slow(["admin"], async (c, a) => {
	const [from, to] = [day(a.from), day(a.to)];
	if (!from || !to || from > to) throw new UserError("Choose a valid date range.");
	return { done: `Sent to ${await emailExcel(c, from, to, c.user.username)}.` };
});
var backupPlan = save(["admin"], async (c, a) => {
	const next = {};
	if ("smtp_host" in a) {
		next.smtp_host = text$1(a.smtp_host, 200).toLowerCase();
		next.smtp_port = String(whole(a.smtp_port, "Port", {
			low: 1,
			high: 65535,
			blank: 465
		}));
		next.smtp_user = text$1(a.smtp_user, 200);
		const password = text$1(a.smtp_pass, 200);
		if (password) await outside.secrets.set("mail", password);
		else if (next.smtp_host !== c.cfg.smtp_host) await outside.secrets.set("mail", null);
	}
	if ("auto_backup" in a) next.auto_backup = a.auto_backup ? "1" : "0";
	if ("backup_keep" in a) next.backup_keep = String(whole(a.backup_keep, "Copies to keep", {
		low: 1,
		high: 365,
		blank: 14
	}));
	if ("email_backup" in a) next.email_backup = choice(a.email_backup, [
		"off",
		"daily",
		"weekly",
		"monthly"
	], "schedule", "off");
	if ("smtp_to" in a) next.smtp_to = text$1(a.smtp_to, 500);
	await c.save(next);
	await c.log("Changed backup settings", "Backup");
	return { done: "Saved." };
});
/** Today's reminders by email, to customers who have an address and were not reminded yet. */
async function emailReminders(c) {
	const due = await c.db.hold(() => c.db.all(`${SELECT_REMINDERS} WHERE r.status='open' AND r.sent_count=0 AND r.due_date<=? AND r.due_date>=? AND COALESCE(c.email,'')<>'' LIMIT 50`, [addDays(c.today(), ahead(c)), addDays(c.today(), -30)]));
	for (const row of due) {
		await sendTo(c, row.customer_email, `${c.cfg.company}: ${row.title}`, reminderText(c, row));
		await c.db.hold(() => c.db.tx(() => markSent(c, row.id, "email")));
	}
	return due.length;
}
var busy = false;
/** The daily copy and the emails that are due. The device with the data calls this every few minutes. */
async function runDue(db) {
	if (busy) return {};
	busy = true;
	try {
		const c = await db.hold(async () => await db.one("SELECT 1 FROM users") ? Ctx.open(db) : null);
		if (!c) return {};
		c.everything();
		const [today, result] = [c.today(), {}];
		if (c.cfg.auto_backup === "1" && !(await outside.files.list()).some((file) => file.name.startsWith(`ease-${today.replaceAll("-", "")}-`) && file.name.endsWith("-auto.ease"))) result.copy = await db.hold(() => makeBackup(c, "auto"));
		const gap = {
			daily: 1,
			weekly: 7,
			monthly: 30
		}[c.cfg.email_backup];
		if (gap && (!c.cfg.email_last || c.cfg.email_last <= addDays(today, -gap))) {
			await db.hold(() => c.save({ email_last: today }));
			try {
				result.email = await emailExcel(c, addDays(today, -gap), today, "schedule");
			} catch (error) {
				result.error = error.message;
			}
		}
		if (c.cfg.remind_email === "1" && Number(c.now().slice(11, 13)) >= 9 && c.cfg.remind_email_last !== today) {
			await db.hold(() => c.save({ remind_email_last: today }));
			try {
				result.reminders = await emailReminders(c);
			} catch (error) {
				result.error = error.message;
			}
		}
		if (result.reminders) db.changed();
		return result;
	} finally {
		busy = false;
	}
}
// src/core/pay.ts
var PAY_TYPES = {
	monthly: "Per month",
	daily: "Per day",
	hourly: "Per hour"
};
var ENTRIES = {
	advance: "Advance paid",
	bonus: "Bonus or extra",
	deduction: "Deduction"
};
/** The time to go by, and how many minutes this device's clock is wrong. With a shared database, its server knows the right time. */
async function clock(c) {
	const off = Number(await c.db.value("SELECT value FROM sync_state WHERE key='clock'") ?? 0);
	return Math.abs(off) >= 120 ? {
		now: moment(c.cfg.timezone, new Date(Date.now() + off * 1e3)),
		off: Math.round(off / 60)
	} : {
		now: c.now(),
		off: 0
	};
}
var hasShift2 = (user) => Boolean(user.shift2_start && user.shift2_end);
function timing(c, user, shift = 1) {
	const grace = user.custom_grace ?? Number(c.cfg.grace);
	if (shift === 2 && hasShift2(user)) return {
		start: user.shift2_start,
		end: user.shift2_end,
		grace: user.shift2_grace ?? grace,
		shift: 2
	};
	return {
		start: user.custom_start || c.cfg.office_start,
		end: user.custom_end || c.cfg.office_end,
		grace,
		shift: 1
	};
}
/** Late counts from the start time once the grace period has passed. */
function arrival(c, user, shift, at) {
	const { start, grace } = timing(c, user, shift);
	const late = minutes(at) - minutes(start);
	return late <= grace ? {
		status: "present",
		late: 0
	} : {
		status: late >= Number(c.cfg.half_day_after) ? "half_day" : "late",
		late
	};
}
function shiftLength(c, user, shift = 1) {
	const { start, end } = timing(c, user, shift);
	return worked(start, end) || 540;
}
/** The first day that counts for this person: when they were added, or their first record if that is earlier. */
async function joined(c, user) {
	const added = String(user.created_at ?? "").slice(0, 10);
	const first = await c.db.value("SELECT MIN(work_date) FROM attendance WHERE user_id=?", [user.id]);
	return added && first && first < added ? first : added;
}
var holidays = async (c, month) => Object.fromEntries((await c.db.all("SELECT * FROM holidays WHERE day LIKE ?", [`${month}%`])).map((row) => [row.day, row.name]));
var monthRecords = async (c, user, month) => Object.fromEntries((await c.db.all("SELECT * FROM attendance WHERE user_id=? AND work_date LIKE ?", [user, `${month}%`])).map((row) => [row.work_date, row]));
var daysOf = (month) => Array.from({ length: monthDays(month) }, (_, i) => `${month}-${String(i + 1).padStart(2, "0")}`);
async function monthSummary(c, user, records, month) {
	const [today, off, free, start] = [
		c.today(),
		Number(c.cfg.weekly_off),
		await holidays(c, month),
		await joined(c, user)
	];
	const count = {
		present: 0,
		late: 0,
		half_day: 0,
		absent: 0,
		before: 0,
		leave: 0,
		holiday: 0
	};
	for (const date of daysOf(month)) {
		if (weekday(date) === off || date > today) continue;
		const record = records[date];
		if (date in free && (!record || record.status === "absent")) count.holiday += Number(date >= start);
		else if (!record && date < start) count.before++;
		else if (!record) count.absent += Number(date !== today);
		else if (record.is_half_day) count.half_day++;
		else count[record.status in count ? record.status : "present"]++;
	}
	const [kind, salary] = [user.pay_type || "monthly", user.salary || 0];
	const rate1 = kind === "monthly" ? salary / 30 : kind === "daily" ? salary : salary * shiftLength(c, user) / 60;
	const rate2 = hasShift2(user) ? rate1 * (user.shift2_pay_rate || 1) : rate1;
	const half = (user.half_day_percent ?? 50) / 100;
	let cut = kind === "monthly" ? (count.absent + count.before) * rate1 : 0;
	let [extra, shift2, byDay, over, total] = [
		0,
		0,
		0,
		0,
		0
	];
	for (const [date, record] of Object.entries(records)) {
		const shift = record.shift_no || 1;
		const rate = shift === 2 ? rate2 : rate1;
		const [spent, length] = [record.work_duration_minutes || 0, shiftLength(c, user, shift)];
		shift2 += Number(shift === 2);
		total += spent;
		if (record.status === "absent") continue;
		byDay += rate;
		if (record.is_half_day || record.status === "late" && c.cfg.late_cut === "half") cut += rate * half;
		else {
			if (record.status === "late" && c.cfg.late_cut === "minutes") cut += rate * Math.min(1, (record.delay_minutes || 0) / length);
			extra += rate - rate1;
		}
		const dayOff = date in free || weekday(date) === off;
		const beyond = dayOff ? spent : spent - length;
		if (beyond > (dayOff ? 0 : Number(c.cfg.overtime_after || 0))) over += beyond;
	}
	const overtime = over / 60 * (user.overtime_rate || 0);
	let earned;
	if (kind === "monthly") earned = Math.max(0, salary - cut + extra);
	else if (kind === "daily") {
		earned = Math.max(0, byDay - cut);
		extra = 0;
	} else {
		earned = (total - (user.overtime_rate ? over : 0)) / 60 * salary;
		cut = extra = 0;
	}
	return {
		...count,
		salary,
		kind,
		rate: round(rate1),
		rate2: round(rate2),
		deduction: round(cut),
		extra: round(extra),
		shift2,
		over,
		overtime: round(overtime),
		earned: round(earned + overtime),
		minutes: total
	};
}
/** The days of a month for the calendar, with empty places before the 1st so that weeks start on Monday. */
async function calendar(c, user, records, month) {
	const [today, off, start, free] = [
		c.today(),
		Number(c.cfg.weekly_off),
		await joined(c, user),
		await holidays(c, month)
	];
	const days = daysOf(month).map((date, i) => {
		const record = records[date] ?? null;
		const state = record ? record.is_half_day ? "half_day" : record.status || "present" : date in free ? "holiday" : weekday(date) === off ? "off" : date >= today ? "future" : date < start ? "before" : "absent";
		return {
			n: i + 1,
			date,
			record,
			state,
			name: free[date] ?? ""
		};
	});
	return [...Array(weekday(`${month}-01`)).fill(null), ...days];
}
/** Everything that belongs on a payslip. A finished payslip keeps its numbers, whatever changes afterwards. */
async function slip(c, user, month, records) {
	const done = await c.db.one("SELECT * FROM payslips WHERE user_id=? AND month=?", [user.id, month]);
	if (done) return {
		...json(done.data, {}),
		done,
		net: done.net
	};
	const entries = await c.db.all("SELECT * FROM pay_entries WHERE user_id=? AND day LIKE ? ORDER BY day,id", [user.id, `${month}%`]);
	const out = await monthSummary(c, user, records ?? await monthRecords(c, user.id, month), month);
	const sums = Object.fromEntries(Object.keys(ENTRIES).map((kind) => [kind, round(entries.filter((row) => row.kind === kind).reduce((sum, row) => sum + row.amount, 0))]));
	return {
		...out,
		entries,
		sums,
		done: null,
		carried: 0,
		net: round(out.earned + sums.bonus - sums.deduction - sums.advance)
	};
}
/** The cashbook entry of a salary or an advance was deleted. */
async function forgetCash(c, id) {
	await c.db.run("UPDATE payslips SET paid_on='', paid_by='', cash_id=NULL WHERE cash_id=?", [id]);
	await c.db.run("UPDATE pay_entries SET cash_id=NULL WHERE cash_id=?", [id]);
}
// src/core/models.ts
var list = (text) => text.split("\n").flatMap((line) => {
	const at = line.indexOf(":");
	return line.slice(at + 1).split("|").map((model) => [line.slice(0, at), model]);
});
var MODELS = {
	printer: list("HP:LaserJet 1020|LaserJet 1010|LaserJet 1018|LaserJet P1005|LaserJet P1006|LaserJet P1007|LaserJet P1008|LaserJet P1102|LaserJet P1102W|LaserJet P1505|LaserJet P2015|LaserJet P2035|LaserJet P2055|LaserJet M1005|LaserJet M1136|LaserJet M1210|LaserJet M1213nf|LaserJet M1217nfw|LaserJet M126nw|LaserJet M127fn|LaserJet M402d|LaserJet M402n|LaserJet M404n|LaserJet M404dn|LaserJet M501dn|LaserJet M506dn|LaserJet Pro M15w|LaserJet Pro M28w|LaserJet Pro M203dw|LaserJet Pro M227fdw|LaserJet Pro M428dw|DeskJet 2331|DeskJet 2621|DeskJet 2723|DeskJet 3776|DeskJet Ink Advantage 3545|DeskJet Ink Advantage 4535|OfficeJet 7110|OfficeJet Pro 7740|OfficeJet Pro 8210|OfficeJet Pro 9010|OfficeJet Pro 9020|Ink Tank 115|Ink Tank 315|Ink Tank 415|Ink Tank 419|Smart Tank 500|Smart Tank 515|Color LaserJet Pro M252dw|Color LaserJet Pro MFP M281fdw|Color LaserJet Pro M479fdw\nCanon:LBP2900|LBP2900B|LBP3000|LBP6000|LBP6030|LBP6030W|LBP6230dn|LBP6300dn|LBP6460dn|LBP7010C|LBP7018C|MF3010|MF4410|MF4420n|MF4430|MF4450|MF4550d|MF4570dn|MF4580dn|MF232w|MF237w|MF244dw|MF247dw|MF3040|MF522x|MF525x|PIXMA G1000|PIXMA G2000|PIXMA G2010|PIXMA G3000|PIXMA G3010|PIXMA G4000|PIXMA G4010|PIXMA G5070|PIXMA G6070|PIXMA E3170|PIXMA E3470|PIXMA E4270|PIXMA iP2870|PIXMA iP2872|PIXMA iX6770\nEpson:L130|L220|L310|L360|L380|L385|L395|L405|L455|L475|L485|L565|L575|L605|L655|L805|L1300|L3110|L3150|L3250|L3252|L4150|L4160|L5190|L6160|L6170|L6190|EcoTank L3116|EcoTank L3256|M100|M105|M200|M205|WorkForce WF-7111|WorkForce WF-7211\nSamsung:ML-1610|ML-1710|ML-2010|ML-2160|ML-2165W|ML-2510|ML-2851ND|SCX-3200|SCX-3201|SCX-3400|SCX-3401|SCX-4100|SCX-4200|SCX-4521F|SCX-4623F|SCX-4826FN|M2020|M2020W|M2021|M2021W|M2070|M2070F|M2070FW|M2071FH|M2835DW|M3015DW|SL-M2022|SL-M2022W\nBrother:HL-1110|HL-1111|HL-1201|HL-1211W|HL-2240D|HL-2250DN|HL-2270DW|HL-5370DW|HL-6180DW|DCP-1511|DCP-1514|DCP-7055|DCP-7060D|DCP-7065DN|DCP-L2520D|DCP-L2540DW|DCP-T220|DCP-T310|DCP-T420W|DCP-T510W|DCP-T720DW|DCP-T820DW|DCP-J100|DCP-J105|MFC-1810|MFC-1815|MFC-7360N|MFC-7460DN|MFC-7860DW|MFC-L2700D|MFC-L2701D|MFC-L2701DW|MFC-L2720DW|MFC-L2740DW|MFC-J200|MFC-J430W\nTVS:LP 45 Lite|LP 46|LP 46 Neo|RP 3150 Star|RP 3160 Gold|RP 3200 Star|RP 3250 Star|MSP 240 Star|MSP 245 Star|MSP 250 Star|MSP 355 Star|MSP 430|MSP 455 XL|MSP 250 Classic|HD 355\nTSC:TTP-225|TTP-244 Pro|TTP-244 CE|TTP-247|TTP-247 Plus|TTP-342 Pro|TTP-342 Plus|DA200|DA300|DA400|MH240|MH240T|MH340|MH340T|ML240|ML340|TE200|TE300|TX200|TX300|TX600\nZebra:GK420d|GK420t|GT800|ZP450|ZD220|ZD230|ZD420|ZD620|ZT230|ZT410|ZT610\nHoneywell:PC42t|PC43d|PM42|PM43\nPantum:P2200|P2500W|P2506W|P3300DW|M6500W|M6550NW|M6559NW|M6600NW|M6607NW|M7100DW|M7200FDW\nRicoh:SP 111|SP 111SU|SP 210|SP 210SU|SP 211|SP 212SFNw|SP 310DN|SP 325DNw|SP 3600DN|MP 2014|MP 2014D|MP 2554\nXerox:Phaser 3020|Phaser 3052|Phaser 3260|WorkCentre 3025|WorkCentre 3215|WorkCentre 3225|WorkCentre 3335|WorkCentre 6515"),
	car: list("Maruti Suzuki:Alto|Alto K10|WagonR|Swift|Dzire|Baleno|Celerio|S-Presso|Ignis|Ertiga|XL6|Brezza|Fronx|Grand Vitara|Jimny|Ciaz|Eeco|Omni|Ritz|Zen|800|SX4\nHyundai:i10|Grand i10|Grand i10 Nios|i20|Aura|Xcent|Santro|Eon|Verna|Venue|Creta|Alcazar|Exter|Tucson|Accent\nTata:Tiago|Tigor|Altroz|Punch|Nexon|Harrier|Safari|Curvv|Indica|Indigo|Nano|Sumo|Hexa|Zest|Bolt\nMahindra:Bolero|Bolero Neo|Scorpio|Scorpio-N|Thar|XUV300|XUV 3XO|XUV400|XUV500|XUV700|Marazzo|KUV100|TUV300|Xylo|BE 6\nToyota:Innova|Innova Crysta|Innova Hycross|Fortuner|Glanza|Urban Cruiser|Hyryder|Taisor|Rumion|Etios|Liva|Corolla|Camry\nHonda:City|Amaze|Jazz|WR-V|Elevate|Brio|Civic|CR-V|Mobilio\nKia:Seltos|Sonet|Carens|Carnival|Syros|EV6\nRenault:Kwid|Triber|Kiger|Duster|Lodgy\nNissan:Magnite|Micra|Sunny|Terrano\nVolkswagen:Polo|Vento|Virtus|Taigun|Ameo|Tiguan|Jetta\nSkoda:Rapid|Slavia|Kushaq|Kylaq|Octavia|Superb|Fabia|Laura\nFord:EcoSport|Figo|Aspire|Freestyle|Endeavour|Fiesta|Ikon\nChevrolet:Beat|Spark|Cruze|Sail|Tavera|Enjoy\nMG:Hector|Astor|Comet EV|ZS EV|Gloster|Windsor EV\nJeep:Compass|Meridian"),
	bike: list("Hero:Splendor Plus|HF Deluxe|Passion Pro|Glamour|Super Splendor|Xtreme 125R|Xtreme 160R|Xpulse 200|Pleasure Plus|Destini 125|Maestro Edge|Karizma\nHonda:Activa 5G|Activa 6G|Activa 125|Dio|Shine|SP 125|Unicorn|Hornet 2.0|CB350|Livo|Dream Yuga\nTVS:Jupiter|Jupiter 125|Ntorq 125|Apache RTR 160|Apache RTR 180|Apache RTR 200|Raider 125|Sport|Star City Plus|Radeon|XL100|iQube|Scooty Pep+\nBajaj:Pulsar 125|Pulsar 150|Pulsar 180|Pulsar 220F|Pulsar NS200|Pulsar N160|Platina 100|CT 110|Discover 125|Avenger 220|Dominar 400|Chetak\nRoyal Enfield:Classic 350|Bullet 350|Hunter 350|Meteor 350|Himalayan|Interceptor 650|Continental GT 650|Thunderbird\nYamaha:FZ|FZ-S|FZ-X|R15|MT-15|Fascino 125|RayZR 125|Aerox 155|Saluto\nSuzuki:Access 125|Burgman Street|Gixxer|Gixxer SF|Hayate|Avenis\nKTM:Duke 125|Duke 200|Duke 250|Duke 390|RC 200|RC 390|Adventure 390\nOla:S1|S1 Pro|S1 Air|S1 X\nAther:450X|450S|Rizta\nMahindra:Gusto|Centuro|Duro\nJawa:42|Classic|Perak"),
	heavy: list("Tata:Ace|Intra V30|Yodha|407|LPT 1109|LPT 1613|Signa|Prima|Winger\nAshok Leyland:Dost|Bada Dost|Partner|Ecomet|Boss|1616\nMahindra:Bolero Pickup|Supro|Jeeto|Furio|Blazo|265 DI|475 DI|575 DI|Arjun 605\nEicher:Pro 2049|Pro 3015|380|485\nSwaraj:735 FE|744 FE|855 FE\nSonalika:DI 35|DI 745|Tiger 55\nJohn Deere:5050 D|5105|5310"),
	computer: list("HP:Pavilion 15|14s|15s|250 G8|ProBook 440|EliteBook 840|Victus 15|Omen 16|ProDesk 400|All-in-One 24\nDell:Inspiron 15 3511|Inspiron 14|Vostro 3400|Vostro 3510|Latitude 3420|Latitude 5420|XPS 13|G15|OptiPlex 3080\nLenovo:IdeaPad Slim 3|IdeaPad Gaming 3|ThinkPad E14|ThinkPad L14|ThinkBook 15|V15|Legion 5|Yoga Slim 7\nAcer:Aspire 3|Aspire 5|Aspire 7|Nitro 5|Swift 3|Extensa 15|TravelMate\nAsus:VivoBook 14|VivoBook 15|TUF Gaming A15|ROG Strix G15|ZenBook 14|ExpertBook\nApple:MacBook Air|MacBook Pro 13|MacBook Pro 14|iMac 24|Mac mini\nAssembled:Desktop"),
	mobile: list("Samsung:Galaxy A14|Galaxy A15|Galaxy A34|Galaxy A54|Galaxy A55|Galaxy M14|Galaxy M34|Galaxy S21 FE|Galaxy S23|Galaxy S24|Galaxy F15|Galaxy Tab A9\nXiaomi:Redmi 12|Redmi 13C|Redmi Note 11|Redmi Note 12|Redmi Note 13|Redmi A3|Mi 11X|Pad 6\nVivo:Y16|Y21|Y27|Y56|Y200|V27|V29|V30|T2x|T3\nOppo:A17|A18|A38|A58|A78|F21 Pro|F23|F25 Pro|Reno 8|Reno 10\nRealme:C53|C55|C67|Narzo 60|Narzo 70|11 Pro|12 Pro\nOnePlus:Nord CE 3 Lite|Nord 3|Nord CE 4|9R|11R|12R|12\nApple:iPhone 11|iPhone 12|iPhone 13|iPhone 14|iPhone 15|iPhone 16|iPhone SE|iPad\nMotorola:G34|G54|G84|Edge 40|Edge 50\nNokia:105|106|G21|G42|C12"),
	ac: list("Voltas:Split 1 ton|Split 1.5 ton|Window 1.5 ton\nLG:Dual Inverter 1 ton|Dual Inverter 1.5 ton|Window 1.5 ton\nDaikin:FTKF35|FTKF50|FTKM50|MTKM50\nBlue Star:Split 1 ton|Split 1.5 ton|Window 1.5 ton\nHitachi:Split 1.5 ton|Window 1.5 ton\nLloyd:Split 1 ton|Split 1.5 ton\nSamsung:WindFree 1 ton|WindFree 1.5 ton\nCarrier:Split 1 ton|Split 1.5 ton\nPanasonic:Split 1 ton|Split 1.5 ton\nO General:Split 1.5 ton|Window 1.5 ton\nGodrej:Split 1 ton|Split 1.5 ton"),
	purifier: list("Kent:Grand Plus|Pearl|Ace|Super Plus|Sterling|Elegant\nAquaguard:Aura|Marvel|Delight|Ritz|Geneus|Classic\nPureit:Classic|Copper+|Marvella|Advanced\nLivpure:Glo|Bolt|Pep Pro|Zinger\nAO Smith:Z2|Z5|Z8|X2\nHavells:Max|Fab|Digitouch\nLocal:RO assembled"),
	appliance: list("LG:Refrigerator|Washing machine|Microwave\nSamsung:Refrigerator|Washing machine|Microwave\nWhirlpool:Refrigerator|Washing machine\nGodrej:Refrigerator|Washing machine\nHaier:Refrigerator|Washing machine\nIFB:Washing machine|Microwave|Dishwasher\nBosch:Washing machine|Dishwasher\nBajaj:Mixer|Geyser|Fan\nUsha:Fan|Sewing machine\nRacold:Geyser"),
	tv: list("Samsung:LED 32|LED 43|LED 55|Crystal 4K 43|Crystal 4K 55\nLG:LED 32|LED 43|UHD 43|UHD 55|OLED 55\nSony:Bravia 32|Bravia 43|Bravia 55\nMi:TV 32|TV 43|TV 55\nTCL:TV 32|TV 43|TV 55\nOnePlus:Y Series 32|Y Series 43"),
	power: list("Luminous:Zelio 1100|Eco Watt|RC 18000|RC 25000\nMicrotek:UPS EB 1100|Super Power 1100\nExide:Inva Master|Inva Tubular|IT 500\nAmaron:Current 150|Quanta\nLivguard:LG1100|Invertuff\nAPC:Back-UPS 600|Back-UPS 1100"),
	cctv: list("Hikvision:DVR 4 channel|DVR 8 channel|NVR 8 channel|Dome 2MP|Bullet 2MP\nCP Plus:DVR 4 channel|DVR 8 channel|NVR 8 channel|Dome 2.4MP|Bullet 2.4MP\nDahua:DVR 4 channel|DVR 8 channel|Dome 2MP|Bullet 2MP\nTP-Link:Archer C6|Tapo C200|TL-SG1008\nD-Link:DIR-615|DIR-825"),
	bicycle: list("Hero:Sprint|Octane|Ranger|Lectro\nFirefox:Bad Attitude|Rapide|Target\nHercules:Roadeo|Captain\nAvon:Cycle\nBTwin:Riverside|Rockrider|My Bike\nAtlas:Goldline")
};
// src/core/parts.ts
/** Buying and receiving is for people who look after the stock, or after everyone's jobs. */
var buys = (c) => c.can("inventory.edit") || c.can("service.edit_all");
/** The product that is meant: the one that was picked, or the only one with exactly this name. */
async function productOf(c, picked, name) {
	const found = Number(picked) ? await c.db.one("SELECT * FROM products WHERE id=?", [Number(picked)]) : null;
	if (found) return found;
	const same = await c.db.all("SELECT * FROM products WHERE item_name=? COLLATE NOCASE LIMIT 2", [name]);
	return same.length === 1 ? same[0] : null;
}
/** How many: whole numbers for what is counted in the stock. */
var countOf = (value, name, product) => product ? whole(value, `Quantity of ${name}`, {
	low: 1,
	blank: 1
}) : number(value, `Quantity of ${name}`, {
	low: .001,
	blank: 1
});
/** Puts used parts on the bill of a job. The stock is settled afterwards by afterChange. Returns their names. */
async function addParts(c, job, rows) {
	const names = [];
	let at = await c.db.value("SELECT COALESCE(MAX(sort_order),-1) FROM estimates WHERE job_id=?", [job]);
	for (const row of (Array.isArray(rows) ? rows : []).slice(0, 100)) {
		const order = Number(row.order) ? await c.db.one("SELECT * FROM part_orders WHERE id=? AND job_id=? AND status='arrived'", [Number(row.order), job]) : null;
		if (Number(row.order) && !order) throw new UserError("That part was changed by someone else. Look again.");
		const name = order ? order.name : need(row.name, "Part", 200);
		const product = await productOf(c, order ? order.product_id : row.product, name);
		const quantity = countOf(row.qty ?? order?.quantity, name, product);
		const place = text$1(row.place) || order?.stock_source;
		const index = Number.isInteger(row.item) && row.item >= 0 && await c.db.one("SELECT 1 FROM job_printers WHERE job_id=? AND sort_order=?", [job, row.item]) ? row.item : -1;
		await c.db.add("estimates", {
			job_id: job,
			item_description: name,
			quantity,
			unit_price: c.can("service.amounts") ? number(row.price, `Price of ${name}`, { blank: 0 }) : 0,
			printer_index: index,
			sort_order: ++at,
			product_id: product?.id ?? null,
			stock_source: product ? Object.hasOwn(PLACES, place) ? place : placeFor(product, quantity) : "",
			part: 1
		});
		if (order) await c.db.run("UPDATE part_orders SET status='used' WHERE id=?", [order.id]);
		names.push(name);
	}
	return names;
}
/** What a job waits for: '' nothing, 'waiting' for parts that are not here yet, 'here' when they are. */
async function partsNote(c, job) {
	const states = (await c.db.all("SELECT DISTINCT status FROM part_orders WHERE job_id=? AND status<>'used'", [job])).map((row) => row.status);
	return states.some((state) => state !== "arrived") ? "waiting" : states.length ? "here" : "";
}
// src/calls/parts.ts
var parts_exports = /* @__PURE__ */ __exportAll({
	findParts: () => findParts,
	jobParts: () => jobParts,
	partArrived: () => partArrived,
	partAsk: () => partAsk,
	partBack: () => partBack,
	partDrop: () => partDrop,
	partOrdered: () => partOrdered,
	partUnuse: () => partUnuse,
	partUse: () => partUse,
	parts: () => parts$1,
	toOrder: () => toOrder
});
var EDIT$4 = ["service.edit", "service.edit_all"];
var TABS$1 = {
	order: "wanted",
	ordered: "ordered",
	arrived: "arrived"
};
var ORDERS = `SELECT o.*, sj.job_number, sj.status AS job_status, sj.technician, sj.created_by AS job_by, sj.printer_brand, sj.printer_model, COALESCE(sj.place_id,o.place_id) AS at_place, p.quantity AS stock, COALESCE(NULLIF(u.full_name,''),o.created_by) AS by_name
  FROM part_orders o LEFT JOIN service_jobs sj ON sj.id=o.job_id LEFT JOIN products p ON p.id=o.product_id LEFT JOIN users u ON u.username=o.created_by`;
var AT = "COALESCE(sj.place_id,o.place_id)";
/** Who buys sees every part of their locations. The others see those of the jobs they may open, and what they asked for. */
function visible(c) {
	if (buys(c)) return [`(${within$1(c, AT)} OR o.created_by=?)`, [c.user.username]];
	const [mine, params] = reach(c);
	return [`((o.job_id IS NOT NULL AND ${c.can("service.view") ? mine : "0=1"}) OR (o.job_id IS NULL AND (${c.can("inventory.view") ? within$1(c, AT) : "0=1"} OR o.created_by=?)))`, [...c.can("service.view") ? params : [], c.user.username]];
}
/** The job a part belongs to. Its number is enough for people who may not open it. */
var jobOf = (c, row, key = "job_id") => !row.job_number ? null : c.can("service.view") && mayOpen(c, {
	technician: row.technician,
	created_by: row.job_by,
	place_id: row.at_place
}) ? {
	id: row[key],
	number: row.job_number,
	item: `${row.printer_brand ?? ""} ${row.printer_model ?? ""}`.trim(),
	status: row.job_status
} : {
	id: 0,
	number: row.job_number,
	item: "",
	status: ""
};
var orderRow = (c, row) => ({
	id: row.id,
	name: row.name,
	quantity: row.quantity,
	status: row.status,
	supplier: row.supplier,
	note: row.note,
	expected: row.expected,
	late: row.status === "ordered" && Boolean(row.expected) && row.expected < c.today(),
	product: row.stock === null ? 0 : row.product_id,
	stock: c.can("inventory.view") ? row.stock : null,
	place: row.stock_source,
	by: row.by_name,
	mine: row.created_by === c.user.username,
	added: row.created_at,
	arrived_at: row.arrived_at,
	at: placeName(c, row.at_place),
	job: jobOf(c, row)
});
/** Used is what left the stock for a job, or was written down as a part. An estimate that nobody worked on yet is not in it. */
var USED = `FROM estimates e JOIN service_jobs sj ON sj.id=e.job_id LEFT JOIN products p ON p.id=e.product_id
  WHERE (e.part=1 OR (e.product_id IS NOT NULL AND (e.taken>0 OR sj.status IN ${DONE_SQL}))) AND sj.status<>'Cancelled' AND NOT EXISTS(SELECT 1 FROM job_printers x WHERE x.job_id=sj.id AND x.sort_order=e.printer_index AND x.printer_status='Cancelled')`;
var DAY = "COALESCE(NULLIF(substr(sj.actual_completion,1,10),''),NULLIF(sj.received_date,''))";
var SPANS = {
	30: "Last 30 days",
	90: "Last 90 days",
	365: "Last year",
	all: "From the start"
};
var parts$1 = read(["service.view", "inventory.view"], async (c, a) => {
	const [q, tab] = [text$1(a.q, 100), a.tab === "used" || a.tab in TABS$1 ? a.tab : "order"];
	const [seen, params] = visible(c);
	const mine = `${seen} AND ${chosen(c, AT)}`;
	const count = (state, more = "") => c.db.value(`SELECT COUNT(*) FROM part_orders o LEFT JOIN service_jobs sj ON sj.id=o.job_id WHERE o.status=? AND ${mine}${more}`, [state, ...params]);
	const head = {
		tab,
		buys: buys(c),
		amounts: c.can("service.amounts"),
		counts: {
			order: await count("wanted"),
			ordered: await count("ordered"),
			arrived: await count("arrived", " AND sj.status='Pending'")
		},
		add: c.can("inventory.edit"),
		places: PLACES,
		today: c.today(),
		suppliers: buys(c) ? (await c.db.all("SELECT supplier FROM part_orders WHERE supplier<>'' GROUP BY supplier COLLATE NOCASE ORDER BY MAX(id) DESC LIMIT 30")).map((row) => row.supplier) : []
	};
	const none = {
		orders: [],
		used: [],
		sums: false,
		span: "30",
		spans: SPANS,
		text: "",
		low: [],
		lows: 0
	};
	if (tab === "used") {
		const [span, sums] = [a.span in SPANS ? a.span : "30", Boolean(a.sums)];
		const [wheres, args] = [[], []];
		const [own, more] = buys(c) ? [within$1(c, "sj.place_id"), []] : c.can("service.view") ? reach(c) : ["0=1", []];
		wheres.push(own, chosen(c, "sj.place_id"));
		args.push(...more);
		if (span !== "all") {
			wheres.push(`${DAY}>=?`);
			args.push(addDays(c.today(), -Number(span)));
		}
		if (q) {
			wheres.push("(e.item_description LIKE ? ESCAPE '\\' OR sj.job_number LIKE ? ESCAPE '\\')");
			args.push(like(q), like(q));
		}
		const where = `${USED}${wheres.map((one) => ` AND ${one}`).join("")}`;
		const { rows, ...page } = await list$1(c, sums ? `SELECT MAX(e.item_description) AS name, SUM(e.quantity) AS quantity, COUNT(DISTINCT e.job_id) AS jobs, SUM(e.quantity*e.unit_price) AS amount, MAX(p.quantity) AS stock ${where} GROUP BY COALESCE('p'||e.product_id, lower(e.item_description)) ORDER BY quantity DESC, name COLLATE NOCASE` : `SELECT e.id, e.item_description AS name, e.quantity, e.quantity*e.unit_price AS amount, e.product_id, e.taken, e.job_id, ${DAY} AS day, sj.job_number, sj.status AS job_status, sj.technician, sj.created_by AS job_by, sj.printer_brand, sj.printer_model, sj.place_id AS at_place ${where} ORDER BY day DESC, e.id DESC`, args, a, (row) => sums ? {
			name: row.name,
			quantity: row.quantity,
			jobs: row.jobs,
			amount: head.amounts ? row.amount : null,
			stock: c.can("inventory.view") ? row.stock : null
		} : {
			id: row.id,
			name: row.name,
			quantity: row.quantity,
			amount: head.amounts ? row.amount : null,
			stock: row.taken > 0,
			day: row.day,
			who: row.technician,
			at: placeName(c, row.at_place),
			job: jobOf(c, row)
		});
		return {
			...head,
			...none,
			used: rows,
			sums,
			span,
			...page
		};
	}
	const where = `WHERE o.status='${TABS$1[tab]}' AND ${mine}${q ? " AND (o.name LIKE ? ESCAPE '\\' OR o.supplier LIKE ? ESCAPE '\\' OR o.note LIKE ? ESCAPE '\\' OR sj.job_number LIKE ? ESCAPE '\\')" : ""}`;
	const args = [...params, ...q ? Array(4).fill(like(q)) : []];
	const { rows, ...page } = await list$1(c, `${ORDERS} ${where} ORDER BY ${tab === "order" ? "o.id DESC" : tab === "ordered" ? "o.expected='', o.expected, o.id" : "o.arrived_at DESC, o.id DESC"}`, args, a);
	let message = "";
	if (tab === "order" && page.total) {
		const all = await c.db.all(`SELECT o.name, SUM(o.quantity) AS quantity FROM part_orders o LEFT JOIN service_jobs sj ON sj.id=o.job_id ${where} GROUP BY o.name COLLATE NOCASE ORDER BY o.name COLLATE NOCASE LIMIT 300`, args);
		message = [
			`*${c.cfg.company}*`,
			`Parts needed, ${nice(c.today())}`,
			"",
			...all.map((row) => `• ${row.name} × ${qty(row.quantity)}`)
		].join("\n");
	}
	const LOW = "FROM products p WHERE p.quantity<=p.low_stock_threshold AND NOT EXISTS(SELECT 1 FROM part_orders o WHERE o.product_id=p.id AND o.job_id IS NULL AND o.status IN ('wanted','ordered'))";
	const hint = tab === "order" && !q && head.buys && c.can("inventory.view");
	return {
		...head,
		...none,
		orders: rows.map((row) => orderRow(c, row)),
		text: message,
		...page,
		lows: hint ? await c.db.value(`SELECT COUNT(*) ${LOW}`) : 0,
		low: hint ? (await c.db.all(`SELECT p.id, p.item_name, p.quantity, p.low_stock_threshold ${LOW} ORDER BY p.quantity, p.item_name COLLATE NOCASE LIMIT 8`)).map((row) => ({
			id: row.id,
			name: row.item_name,
			left: row.quantity,
			want: Math.max(1, row.low_stock_threshold * 2 - row.quantity)
		})) : []
	};
});
/** What the parts of one job look like on its page. */
async function jobParts(c, job, lines, off) {
	return {
		orders: (await c.db.all(`${ORDERS} WHERE o.job_id=? AND o.status<>'used' ORDER BY o.id`, [job.id])).map((row) => orderRow(c, row)),
		used: lines.filter((line) => (line.part || line.product_id) && !off.includes(line.printer_index)).map((line) => ({
			id: line.id,
			name: line.item_description,
			quantity: line.quantity,
			stock: Boolean(line.product_id),
			taken: line.taken > 0,
			/** Nobody loses a price they cannot see. */ drop: c.can("service.amounts") || !line.unit_price
		}))
	};
}
/** Parts from the stock, and what was used or ordered before. */
var findParts = read([...EDIT$4, "inventory.edit"], async (c, a) => {
	const q = text$1(a.q, 100);
	const see = c.can("inventory.view") || c.can("service.amounts");
	const out = (await c.db.all(`SELECT p.*, (SELECT unit_price FROM estimates e WHERE e.product_id=p.id ORDER BY e.id DESC LIMIT 1) AS price FROM products p
    WHERE item_name LIKE ? ESCAPE '\\' OR sub_category LIKE ? ESCAPE '\\' ORDER BY item_name LIKE ? ESCAPE '\\' DESC, quantity<=0, item_name COLLATE NOCASE LIMIT 10`, [
		like(q),
		like(q),
		like(q).slice(1)
	])).map((row) => ({
		label: row.item_name,
		note: row.quantity <= 0 ? "Out of stock" : see ? `${row.quantity} in stock` : "In stock",
		product: row.id,
		place: placeFor(row),
		left: Math.max(0, row.quantity),
		price: c.can("service.amounts") ? row.price || "" : ""
	}));
	const known = new Set(out.map((row) => row.label.toLowerCase()));
	for (const row of await c.db.all("SELECT name, MAX(id) AS last FROM (SELECT name, id FROM part_orders WHERE product_id IS NULL UNION ALL SELECT item_description, id FROM estimates WHERE part=1 AND product_id IS NULL) WHERE name LIKE ? ESCAPE '\\' GROUP BY lower(name) ORDER BY last DESC LIMIT 6", [like(q)])) if (!known.has(row.name.toLowerCase())) out.push({
		label: row.name,
		note: "Not in the stock list",
		product: 0,
		place: "",
		left: null,
		price: ""
	});
	return out;
});
var touch = (c, job) => c.db.run("UPDATE service_jobs SET updated_at=?, version=version+1 WHERE id=?", [c.now(), job]);
var partUse = save(EDIT$4, async (c, a) => {
	const job = await jobOr(c, a.job);
	requireEdit(c, job);
	const [name] = await addParts(c, job.id, [a]);
	await touch(c, job.id);
	await afterChange(c, job.id);
	await c.log("Used part", "Parts", `${job.job_number} · ${name}`);
	return { done: `${name} is on the job.` };
});
var partUnuse = save(EDIT$4, async (c, a) => {
	const job = await jobOr(c, a.job);
	requireEdit(c, job);
	const before = await linesOf(c, job.id);
	const line = before.find((one) => one.id === id(a.id) && (one.part || one.product_id));
	if (!line) throw missing("part");
	if (line.unit_price && !c.can("service.amounts")) throw new UserError("This part has a price. Ask someone who may change prices.", "denied");
	await c.db.run("DELETE FROM estimates WHERE id=?", [line.id]);
	await c.db.run("UPDATE part_orders SET status='arrived' WHERE id=(SELECT id FROM part_orders WHERE job_id=? AND status='used' AND name=? COLLATE NOCASE ORDER BY id DESC LIMIT 1)", [job.id, line.item_description]);
	await touch(c, job.id);
	await afterChange(c, job.id, before);
	await c.log("Removed part", "Parts", `${job.job_number} · ${line.item_description}`);
	return { done: `${line.item_description} was taken off the job.` };
});
async function orderOr(c, value, states) {
	const [mine, params] = visible(c);
	const row = await c.db.one(`${ORDERS} WHERE o.id=? AND ${mine}`, [id(value), ...params]);
	if (!row) throw missing("part");
	if (!states.includes(row.status)) throw new UserError("Someone else changed this part already. Look again.");
	return row;
}
function mustBuy(c) {
	if (!buys(c)) throw new UserError("Only people who look after the stock can do this.", "denied");
}
/** Puts a part on the list of what to order, or changes it there. */
var partAsk = save([...EDIT$4, "inventory.edit"], async (c, a) => {
	const old = a.id ? await orderOr(c, a.id, ["wanted", "ordered"]) : null;
	if (old && !buys(c) && !(old.created_by === c.user.username && old.status === "wanted")) throw new UserError("Only the person who asked for it, or who buys parts, can change it.", "denied");
	const name = need(a.name, "Part", 200);
	const product = await productOf(c, a.product, name);
	const values = {
		name: product?.item_name ?? name,
		product_id: product?.id ?? null,
		quantity: countOf(a.qty, name, product),
		note: text$1(a.note, 500),
		...buys(c) ? { supplier: text$1(a.supplier, 120) } : {}
	};
	if (old) {
		await c.db.set("part_orders", {
			...values,
			...old.status === "ordered" ? { expected: date(a.expected, "Expected on", false) } : {}
		}, "id=?", [old.id]);
		await c.log("Changed part to order", "Parts", values.name);
		return { done: "Saved." };
	}
	const job = a.job ? await jobOr(c, a.job) : null;
	if (job) requireEdit(c, job);
	else c.need("inventory.edit");
	const same = await c.db.one("SELECT * FROM part_orders WHERE status='wanted' AND job_id IS ? AND name=? COLLATE NOCASE", [job?.id ?? null, values.name]);
	if (same) await c.db.set("part_orders", {
		quantity: same.quantity + values.quantity,
		note: values.note || same.note
	}, "id=?", [same.id]);
	else await c.db.add("part_orders", {
		...values,
		job_id: job?.id ?? null,
		place_id: job ? job.place_id : choosePlace(c, a.place_id),
		status: "wanted",
		created_by: c.user.username,
		created_at: c.now()
	});
	await c.log("Part to order", "Parts", `${values.name} × ${qty(values.quantity)}${job ? ` · ${job.job_number}` : ""}`);
	return { done: `${values.name} is on the list to order.` };
});
var partOrdered = save(["inventory.edit", "service.edit_all"], async (c, a) => {
	const ids = (Array.isArray(a.ids) ? a.ids : [a.ids]).map(id).filter(Boolean).slice(0, 200);
	if (!ids.length) throw new UserError("Choose what was ordered.");
	const [supplier, expected] = [text$1(a.supplier, 120), date(a.expected, "Expected on", false)];
	const names = [];
	for (const one of ids) {
		const row = await orderOr(c, one, ["wanted"]);
		await c.db.set("part_orders", {
			status: "ordered",
			supplier: supplier || row.supplier,
			expected,
			ordered_by: c.user.username,
			ordered_at: c.now()
		}, "id=?", [row.id]);
		names.push(row.name);
	}
	await c.log("Ordered parts", "Parts", `${names.join(", ")}${supplier ? ` · ${supplier}` : ""}`);
	return { done: ids.length === 1 ? `${names[0]} is ordered.` : `${ids.length} parts are ordered.` };
});
/** It is here. What the shop keeps in stock goes into the stock, and the job takes it from there. */
var partArrived = save(["inventory.edit", "service.edit_all"], async (c, a) => {
	const row = await orderOr(c, a.id, ["wanted", "ordered"]);
	const product = row.product_id ? await c.db.one("SELECT * FROM products WHERE id=?", [row.product_id]) : null;
	const count = countOf(a.qty ?? row.quantity, row.name, product);
	if (count > row.quantity * 100) throw new UserError("Check the quantity. It is far more than was ordered.");
	const place = product ? choice(a.place, Object.keys(PLACES), "place", "office") : "";
	if (product) await putBack(c, product.id, count, place);
	const here = {
		status: "arrived",
		quantity: count,
		stock_source: place,
		taken: product ? -count : 0,
		arrived_at: c.now()
	};
	const left = Math.round((row.quantity - count) * 1e3) / 1e3;
	if (left > 0) {
		await c.db.run("UPDATE part_orders SET quantity=? WHERE id=?", [left, row.id]);
		await c.db.add("part_orders", {
			job_id: row.job_id,
			place_id: row.place_id,
			product_id: row.product_id,
			name: row.name,
			supplier: row.supplier,
			note: row.note,
			expected: row.expected,
			created_by: row.created_by,
			created_at: row.created_at,
			ordered_by: row.ordered_by,
			ordered_at: row.ordered_at,
			...here
		});
	} else await c.db.set("part_orders", here, "id=?", [row.id]);
	await c.log("Part arrived", "Parts", `${row.name} × ${qty(count)}${row.job_number ? ` · ${row.job_number}` : ""}`);
	return { done: `${row.name} is here.${product ? ` ${qty(count)} went into the stock.` : ""}${left > 0 ? ` ${qty(left)} still to come.` : ""}` };
});
/** One step back, for a slip of the finger. */
var partBack = save(["inventory.edit", "service.edit_all"], async (c, a) => {
	const row = await orderOr(c, a.id, ["ordered", "arrived"]);
	if (row.status === "arrived") {
		if (row.taken < 0) await take(c, row.product_id, -row.taken, row.stock_source);
		await c.db.set("part_orders", {
			status: row.ordered_at ? "ordered" : "wanted",
			taken: 0,
			stock_source: "",
			arrived_at: ""
		}, "id=?", [row.id]);
	} else await c.db.set("part_orders", {
		status: "wanted",
		expected: "",
		ordered_by: "",
		ordered_at: ""
	}, "id=?", [row.id]);
	await c.log("Took back a step", "Parts", row.name);
	return { done: `${row.name} is back where it was.` };
});
var partDrop = save([...EDIT$4, "inventory.edit"], async (c, a) => {
	const row = await orderOr(c, a.id, ["wanted", "ordered"]);
	if (!(row.created_by === c.user.username && row.status === "wanted")) mustBuy(c);
	await c.db.run("DELETE FROM part_orders WHERE id=?", [row.id]);
	await c.log("Removed part to order", "Parts", row.name);
	return { done: `${row.name} is off the list.` };
});
/** For the menu and the first page: how many parts somebody has to order. */
var toOrder = async (c) => buys(c) ? c.db.value(`SELECT COUNT(*) FROM part_orders o LEFT JOIN service_jobs sj ON sj.id=o.job_id WHERE o.status='wanted' AND ${shownAt(c, AT)}`) : 0;
// src/calls/closing.ts
var closing_exports = /* @__PURE__ */ __exportAll({
	jobClose: () => jobClose,
	jobClosing: () => jobClosing,
	jobNext: () => jobNext,
	reminds: () => reminds
});
var EDIT$3 = ["service.edit", "service.edit_all"];
var reminds = (c, job) => Boolean(job.customer_id) && !c.off.includes("reminders");
var jobClosing = read(EDIT$3, async (c, a) => {
	const raw = await jobOr(c, a.id);
	requireEdit(c, raw);
	const [job, items, lines] = [
		veilJob(c, raw),
		await itemsOf(c, raw),
		await linesOf(c, raw.id)
	];
	const { orders, used } = await jobParts(c, raw, lines, items.filter((item) => item.printer_status === UNDONE).map((item) => item.sort_order));
	const remind = reminds(c, raw);
	return {
		job,
		over: CLOSED.includes(raw.status),
		items: items.map((item) => ({
			at: item.sort_order,
			name: item.name
		})),
		used,
		arrived: orders.filter((row) => row.status === "arrived"),
		waiting: orders.filter((row) => row.status !== "arrived"),
		remind,
		places: PLACES,
		today: c.today(),
		amounts: c.can("service.amounts"),
		balance: c.can("service.amounts") ? round((raw.total ?? 0) - (raw.received ?? 0)) : 0,
		/** What is planned when nobody chooses anything. */
		usual: remind ? (await plansOf(c, {
			...raw,
			next_service: ""
		})).plans.map(({ title, due, days = 0, months = 0 }) => ({
			title,
			due,
			days,
			months
		})) : [],
		services: (await c.db.all("SELECT name FROM services ORDER BY name COLLATE NOCASE")).map((row) => row.name)
	};
});
/** What was chosen has to lie ahead. */
function nextOf(c, a) {
	const next = readNext(a);
	if (/^\d{4}-/.test(next.next_service) && next.next_service <= c.today()) throw new UserError("Choose a day after today for the next service.");
	return next;
}
var told = async (c, job) => {
	const plan = await c.db.one("SELECT due_date FROM reminders WHERE job_id=? AND status='open' ORDER BY due_date LIMIT 1", [job]);
	return plan ? ` Next service on ${nice(plan.due_date)}.` : "";
};
var jobClose = save(EDIT$3, async (c, a) => {
	const job = await jobOr(c, a.id);
	requireEdit(c, job);
	if (CLOSED.includes(job.status)) throw new UserError(`${job.job_number} is closed already.`);
	const status = a.repaired === false ? UNDONE : "Closed";
	const parts = status === "Cancelled" ? [] : await addParts(c, job.id, a.parts);
	await c.db.set("service_jobs", {
		outcome: text$1(a.outcome),
		...status === "Cancelled" || !reminds(c, job) ? {} : nextOf(c, a)
	}, "id=?", [job.id]);
	await setStatus(c, job, status);
	await c.log("Closed job", "Service", [
		job.job_number,
		status === "Cancelled" ? "not repaired" : "",
		...parts
	].filter(Boolean).join(" · "));
	return { done: `${job.job_number} is closed.${await told(c, job.id)}` };
});
/** Another next service for a job, also after it was closed. */
var jobNext = save(EDIT$3, async (c, a) => {
	const job = await jobOr(c, a.id);
	requireEdit(c, job);
	if (!reminds(c, job)) throw new UserError("This job has no customer to remind.");
	await c.db.set("service_jobs", {
		...nextOf(c, a),
		updated_at: c.now(),
		version: job.version + 1
	}, "id=?", [job.id]);
	if (DONE.includes(job.status)) await afterJob(c, job.id);
	else await afterChange(c, job.id);
	await c.log("Next service", "Service", job.job_number);
	return { done: `Saved.${await told(c, job.id)}` };
});
// src/calls/service.ts
var service_exports = /* @__PURE__ */ __exportAll({
	catalog: () => catalog$1,
	catalogDelete: () => catalogDelete,
	catalogSave: () => catalogSave,
	clockTime: () => clockTime,
	date: () => date,
	findBrands: () => findBrands,
	findJobs: () => findJobs,
	findLines: () => findLines,
	findModels: () => findModels,
	findOwned: () => findOwned,
	findSerials: () => findSerials,
	job: () => job,
	jobDelete: () => jobDelete,
	jobForm: () => jobForm,
	jobItems: () => jobItems,
	jobLookup: () => jobLookup,
	jobMove: () => jobMove,
	jobOr: () => jobOr,
	jobPin: () => jobPin,
	jobSave: () => jobSave,
	jobSchedule: () => jobSchedule,
	jobStatus: () => jobStatus,
	jobs: () => jobs
});
var TABS = {
	pending: "sj.status='Pending'",
	repaired: "sj.status='Repaired'",
	closed: `sj.status IN ${CLOSED_SQL}`,
	all: "1=1",
	late: `sj.status='Pending' AND COALESCE(sj.estimated_completion,'')<>'' AND sj.estimated_completion<:day`
};
var ITEM_CHOICES = ITEM_STATES.map((state) => [state, say(state)]);
var EDIT$2 = ["service.edit", "service.edit_all"];
var TYPE = ["service.create", ...EDIT$2];
async function jobOr(c, value) {
	const job = await rawJob(c, id(value));
	if (!job) throw missing("job");
	return job;
}
function date(value, label, required = true) {
	const typed = text$1(value);
	if (!typed && !required) return "";
	const found = day(typed);
	if (!found) throw new UserError(typed ? `${label} is not a valid date.` : `${label} is required.`);
	return found;
}
function clockTime(value, label) {
	const typed = text$1(value);
	if (typed && !isClock(typed)) throw new UserError(`${label} is not a valid time.`);
	return typed;
}
var jobs = read(["service.view"], async (c, a) => {
	const [q, tech, kind] = [
		"q",
		"tech",
		"kind"
	].map((key) => text$1(a[key], 200));
	const tab = a.tab in TABS ? a.tab : "pending";
	const [where, params] = reach(c);
	const wheres = [where];
	if (!q) wheres.push(chosen(c, "sj.place_id"), TABS[tab].replace(":day", `'${c.today()}'`));
	if (tech) {
		wheres.push("sj.technician=?");
		params.push(tech === "-" ? "" : tech);
	}
	if (kind === "-") wheres.push("NOT EXISTS(SELECT 1 FROM job_printers p WHERE p.job_id=sj.id)");
	if (c.kinds.some((one) => one.key === kind)) {
		wheres.push("EXISTS(SELECT 1 FROM job_printers p WHERE p.job_id=sj.id AND p.kind=?)");
		params.push(kind);
	}
	if (q) {
		const fields = [
			"sj.job_number",
			"sj.title",
			"sj.printer_brand||' '||sj.printer_model",
			"sj.serial_number",
			"sj.technician",
			"sj.problem_description",
			...c.can("clients.names") ? ["c.name"] : [],
			...c.can("clients.contact") ? ["c.phone"] : []
		];
		const [found, key] = [await byPhone(c, q), serialKey(q)];
		wheres.push(`(${fields.map((field) => `${field} LIKE ? ESCAPE '\\'`).join(" OR ")} OR sj.customer_id=?
      OR EXISTS(SELECT 1 FROM job_printers p LEFT JOIN assets a ON a.id=p.asset_id WHERE p.job_id=sj.id AND
      (p.serial_number LIKE ? ESCAPE '\\' OR p.printer_brand||' '||p.printer_model LIKE ? ESCAPE '\\' OR (?<>'' AND a.serial_key LIKE ?))))`);
		params.push(...fields.map(() => like(q)), found?.id ?? 0, like(q), like(q), key.length > 2 ? key : "", `%${key}%`);
	}
	const page = await list$1(c, `${SELECT_JOBS} WHERE ${wheres.join(" AND ")} ORDER BY sj.pinned DESC, sj.status IN ${CLOSED_SQL}, sj.received_date DESC, sj.id DESC`, params, a, async (row) => ({
		...veilJob(c, row),
		count: await c.db.value("SELECT COUNT(*) FROM job_printers WHERE job_id=?", [row.id]),
		parts: await partsNote(c, row.id)
	}));
	const [mine, args] = scope(c);
	const counts = await c.db.one(`SELECT ${[
		"pending",
		"repaired",
		"late"
	].map((key) => `COALESCE(SUM(${TABS[key].replace(":day", `'${c.today()}'`)}),0) AS ${key}`).join()} FROM service_jobs sj WHERE ${mine}`, args);
	const [all, own] = reach(c);
	const places = c.places.length > 1 ? await c.db.all(`SELECT ${placeKey(c, "sj.place_id")} AS id, COUNT(*) AS n FROM service_jobs sj WHERE ${all} AND ${q ? "1=1" : TABS[tab].replace(":day", `'${c.today()}'`)} GROUP BY 1`, own) : [];
	return {
		...page,
		tab,
		counts,
		places,
		team: await team(c),
		kinds: active(c).map(({ key, name, plural }) => ({
			key,
			name,
			plural
		})),
		elsewhere: Boolean(q && !page.total && c.can("service.lookup") && (await findAssets(c, q)).length)
	};
});
/** The history of any device by its number. It never says whose device it is, so everybody at the counter may use it. */
var jobLookup = save(["service.lookup"], async (c, a) => {
	const q = text$1(a.q, 60);
	const found = q ? await findAssets(c, q) : [];
	if (q && !a.quiet) await c.log("Looked up a device", "Service", `${q} · ${found.length || "not"} found`);
	return {
		q,
		number: serialKey(q),
		found: await Promise.all(found.map(async ({ id: asset }) => {
			const row = await getAsset(c, asset);
			const past = found.length === 1 ? await visits(c, asset) : [];
			return {
				id: asset,
				name: assetName(c, row),
				summary: assetSummary(c, row),
				kind: kindOf(c, row.kind).name,
				last: await lastVisit(c, asset),
				visits: past.map((visit) => ({
					id: visit.id,
					job_number: visit.job_number,
					received_date: visit.received_date,
					status: visit.status,
					title: visit.title,
					problem: visit.problem_description,
					outcome: visit.outcome,
					details: shown(kindOf(c, visit.kind), visit.data, "visit"),
					place: placeName(c, visit.place_id),
					mine: mayOpen(c, visit)
				}))
			};
		}))
	};
});
var jobSchedule = read(["service.view"], async (c) => {
	const [where, params] = scope(c);
	return jobRows(c, `${SELECT_JOBS} WHERE sj.visit_date>=? AND sj.status NOT IN ${CLOSED_SQL} AND ${where} ORDER BY sj.visit_date, sj.visit_time LIMIT 300`, [c.today(), ...params]);
});
/** What the form shows for a job, a new one (perhaps for a known device or from a reminder) or one to change. */
var jobForm = read(TYPE, async (c, a) => {
	let [job, items, lines, reminder] = [
		{},
		[],
		[],
		0
	];
	if (a.id) {
		const raw = await jobOr(c, a.id);
		requireEdit(c, raw);
		job = veilJob(c, raw);
		items = (await itemsOf(c, raw)).map((item, at) => ({
			key: `k${at}`,
			kind: item.kind,
			brand: item.printer_brand,
			model: item.printer_model,
			serial: item.serial_number,
			state: item.printer_status,
			eta: item.printer_eta,
			data: {
				...item.asset_data,
				...item.data
			},
			checks: item.checks
		}));
		lines = c.can("service.amounts") ? (await c.db.all("SELECT e.*, p.item_name AS product_name FROM estimates e LEFT JOIN products p ON p.id=e.product_id WHERE job_id=? ORDER BY e.sort_order,e.id", [raw.id])).map((line) => ({
			text: line.item_description,
			qty: line.quantity,
			price: line.unit_price,
			item: line.printer_index >= 0 ? `k${line.printer_index}` : "",
			product: line.product_id,
			place: line.stock_source,
			used: line.part,
			part: line.product_name ?? ""
		})) : [];
	} else {
		c.need("service.create");
		let asset = c.can("service.lookup") || c.can("service.all") ? await getAsset(c, id(a.asset)) : null;
		const plan = c.can("reminders.view") ? await c.db.one("SELECT * FROM reminders WHERE id=? AND status='open'", [id(a.reminder)]) : null;
		if (plan) {
			asset = await getAsset(c, plan.asset_id);
			reminder = plan.id;
		}
		const raw = await c.db.one("SELECT * FROM customers WHERE id=?", [plan ? plan.customer_id : asset ? asset.customer_id : c.can("contacts.view") ? id(a.customer) : 0]);
		const customer = raw && veil(c, raw, raw.id);
		const lead = Number(c.cfg.lead_days) || 0;
		job = {
			id: null,
			status: "Pending",
			priority: "Normal",
			received_date: c.today(),
			received_time: c.now().slice(11, 16),
			estimated_completion: lead ? c.addWorkingDays(c.today(), lead) : "",
			gst_percent: Number(c.cfg.default_tax) || 0,
			discount: 0,
			duration: 60,
			mode: MODES[0],
			version: 1,
			customer_id: customer?.id ?? null,
			customer_name: customer?.name ?? "",
			customer_phone: customer?.phone ?? "",
			veiled: customer?.veiled ?? "",
			title: plan?.title ?? "",
			next_service: "",
			next_title: "",
			next_repeat: 0,
			technician: c.can("service.assign") ? "" : c.user.username,
			place_id: choosePlace(c, 0)
		};
		if (asset) items = [{
			key: "n0",
			kind: asset.kind,
			brand: asset.brand,
			model: asset.model,
			serial: asset.serial,
			state: "In Progress",
			eta: "",
			data: Object.fromEntries(kindOf(c, asset.kind).fields.filter((field) => field.per === "asset").map((field) => [field.key, asset.data[field.key] ?? ""])),
			checks: []
		}];
	}
	const spots = openPlaces(c);
	const at = job.id && c.places.length ? c.places.find((one) => one.id === placeOf$1(c, job.place_id)) : null;
	if (at && !spots.includes(at)) spots.push(at);
	const used = active(c);
	for (const item of items) {
		const kind = kindOf(c, item.kind);
		if (!used.includes(kind)) used.push(kind);
	}
	return {
		job,
		items,
		lines,
		reminder,
		customer: await c.ref(job.customer_id),
		team: await team(c),
		statuses: job.status === "Cancelled" ? [...STATUSES.map((one) => [one, one]), [UNDONE, "Closed, not repaired"]] : STATUSES.map((one) => [one, one]),
		states: ITEM_CHOICES,
		modes: MODES,
		priorities: PRIORITIES,
		places: PLACES,
		tax: c.cfg.tax_name,
		defaultTax: Number(c.cfg.default_tax) || 0,
		kinds: used,
		amounts: c.can("service.amounts"),
		assign: c.can("service.assign"),
		spots: spots.map(({ id: key, name, type, kinds }) => ({
			id: key,
			name,
			type,
			kinds
		})),
		at: c.places.length ? placeOf$1(c, job.place_id) : 0,
		services: (await c.db.all("SELECT name FROM services ORDER BY name COLLATE NOCASE")).map((row) => row.name),
		/** For the buttons of the step by step form: what is done most comes first. */
		usual: (await c.db.all(`SELECT s.name, s.kind, s.rate FROM services s LEFT JOIN (SELECT lower(title) AS title, COUNT(*) AS times FROM service_jobs GROUP BY 1) j ON j.title=lower(s.name) ORDER BY COALESCE(j.times,0) DESC, s.name COLLATE NOCASE`)).map((row) => ({
			name: row.name,
			kind: row.kind ?? "",
			rate: c.can("service.amounts") ? Number(row.rate) || 0 : 0
		}))
	};
});
/** Use the picked contact, or a matching one, or add a new one. */
async function customerOf(c, a, job) {
	const [cid, name] = [await c.readRef(a.customer, job?.customer_id), need(a.customer_name, "Customer", 200)];
	const phone = String(a.customer_phone ?? "").includes("•") ? "" : text$1(a.customer_phone, 60);
	const found = cid && await c.db.one("SELECT * FROM customers WHERE id=?", [cid]);
	if (found) {
		if (phone && !found.phone) await c.db.run("UPDATE customers SET phone=?, version=version+1 WHERE id=?", [phone, found.id]);
		return found.id;
	}
	for (const row of await c.db.all("SELECT id,phone FROM customers WHERE name=? COLLATE NOCASE", [name])) if (phoneKey(row.phone) === phoneKey(phone)) return row.id;
	const added = await c.db.add("customers", {
		name,
		phone,
		address: text$1(a.site),
		created_at: c.now()
	});
	await c.log("Added contact", "Contacts", name);
	return added;
}
function readItems(c, rows) {
	const [items, position] = [[], /* @__PURE__ */ new Map()];
	for (const row of (Array.isArray(rows) ? rows : []).slice(0, 200)) {
		const kind = kindOf(c, row.kind);
		const [brand, model, typed, eta] = [
			text$1(row.brand, 80),
			text$1(row.model, 120),
			text$1(row.serial, 80),
			text$1(row.eta)
		];
		const serial = typed === typed.toLowerCase() ? typed.toUpperCase() : typed;
		const data = readFields(kind, row.data ?? {});
		const checks = (Array.isArray(row.checks) ? row.checks : []).map((one) => text$1(one, 120)).filter(Boolean).slice(0, 40);
		if (!brand && !model && !serial && !Object.keys(data).length && !checks.length) continue;
		const state = text$1(row.state) || "In Progress";
		if (!ITEM_STATES.includes(state) || eta && !day(eta)) throw new UserError(`Check the status and date of each ${kind.name.toLowerCase()}.`);
		const part = (per) => Object.fromEntries(kind.fields.filter((field) => field.per === per && field.key in data).map((field) => [field.key, data[field.key]]));
		position.set(String(row.key), items.length);
		items.push({
			brand,
			model,
			serial,
			state,
			eta,
			kind,
			checks,
			kept: part("asset"),
			visit: part("visit"),
			asset: null
		});
	}
	return {
		items,
		position
	};
}
function readLines(rows, position) {
	const lines = [];
	for (const row of (Array.isArray(rows) ? rows : []).slice(0, 500)) {
		const [what, price] = [text$1(row.text, 500), number(row.price, "Price", { blank: 0 })];
		if (!what && !price) continue;
		if (!what) throw new UserError("Describe each estimate line.");
		const product = id(row.product) || null;
		if (product && !Object.hasOwn(PLACES, row.place)) throw new UserError(`Choose where ${what} is taken from.`);
		lines.push({
			item_description: what,
			quantity: product ? whole(row.qty, `Quantity of ${what}`, {
				low: 1,
				blank: 1
			}) : number(row.qty, "Quantity", {
				low: .001,
				blank: 1
			}),
			unit_price: price,
			printer_index: position.get(String(row.item)) ?? -1,
			product_id: product,
			stock_source: product ? row.place : "",
			part: Number(Boolean(row.used))
		});
	}
	return lines;
}
/** Saves a job's rows by changing the ones it has. Replacing them all would double them when two synced devices save the same job. kept: the id of the row that belongs at a position. */
async function keepRows(c, table, job, old, kept, rows) {
	const spare = old.filter((one) => ![...kept.values()].includes(one));
	for (const [at, row] of rows.entries()) {
		const known = kept.get(at) ?? spare.shift();
		if (known) await c.db.set(table, row, "id=?", [known]);
		else await c.db.add(table, {
			job_id: job,
			...row
		});
	}
	for (const one of spare) await c.db.run(`DELETE FROM ${table} WHERE id=?`, [one]);
}
/** One person cannot be booked for two visits at the same time. */
async function checkOverlap(c, job, tech, on, start, length) {
	if (!tech || !on || !start) return;
	for (const other of await c.db.all(`SELECT * FROM service_jobs WHERE technician=? AND visit_date=? AND COALESCE(visit_time,'')<>'' AND id<>? AND status NOT IN ${CLOSED_SQL}`, [
		tech,
		on,
		job
	])) if (minutes(other.visit_time) < minutes(start) + length && minutes(start) < minutes(other.visit_time) + (other.duration || 60)) throw new UserError(`${tech} already has a visit at ${other.visit_time} that day (${other.job_number}).`);
}
var jobSave = save(TYPE, async (c, a) => {
	const job = a.id ? await jobOr(c, a.id) : null;
	if (job) requireEdit(c, job);
	else c.need("service.create");
	const received = date(a.received_date, "Received date");
	const due = date(a.estimated_completion, "Expected date", false);
	if (due && due < received) throw new UserError("The expected date cannot be before the received date.");
	let tech = text$1(a.technician);
	if (!c.can("service.assign")) tech = job ? job.technician ?? "" : c.user.username;
	else if (tech && tech !== job?.technician && !await c.db.one("SELECT 1 FROM users WHERE username=? AND active=1", [tech])) throw new UserError("Choose a team member from the list.");
	const data = {
		title: text$1(a.title, 200),
		problem_description: text$1(a.problem_description),
		notes: text$1(a.notes),
		outcome: text$1(a.outcome),
		status: choice(a.status, [...STATUSES, ...job ? [job.status] : []], "status", "Pending"),
		priority: choice(a.priority, PRIORITIES, "priority", "Normal"),
		received_date: received,
		received_time: clockTime(a.received_time, "Received time"),
		estimated_completion: due,
		technician: tech,
		mode: choice(a.mode, MODES, "location", MODES[0]),
		site: text$1(a.site),
		visit_date: date(a.visit_date, "Visit date", false),
		visit_time: clockTime(a.visit_time, "Visit time"),
		duration: whole(a.duration, "Visit length", {
			low: 5,
			high: 1440,
			blank: 60
		}),
		updated_at: c.now(),
		...readNext(a),
		place_id: choosePlace(c, a.place_id, job ? job.place_id : void 0)
	};
	if (!data.title && !data.problem_description) throw new UserError("Describe the problem or the service needed.");
	if (data.visit_time && !data.visit_date) throw new UserError("Choose the visit date too.");
	const { items, position } = readItems(c, a.items);
	let lines = [];
	if (c.can("service.amounts")) {
		lines = readLines(a.lines, position);
		data.discount = number(a.discount, "Discount", { blank: 0 });
		data.gst_percent = number(a.gst_percent, c.cfg.tax_name, {
			high: 100,
			blank: 0
		});
		if (data.discount > round(lines.filter((line) => line.printer_index < 0 || items[line.printer_index].state !== "Cancelled").reduce((sum, line) => sum + line.quantity * line.unit_price, 0))) throw new UserError("The discount is larger than the estimate.");
	} else if (job) lines = (await linesOf(c, job.id)).map((row) => ({
		item_description: row.item_description,
		quantity: row.quantity,
		unit_price: row.unit_price,
		product_id: row.product_id,
		stock_source: row.stock_source,
		part: row.part,
		printer_index: position.get(`k${row.printer_index}`) ?? -1
	}));
	else data.gst_percent = Number(c.cfg.default_tax) || 0;
	const first = items[0] ?? {
		brand: "",
		model: "",
		serial: ""
	};
	Object.assign(data, {
		customer_id: await customerOf(c, a, job),
		printer_brand: first.brand,
		printer_model: first.model,
		serial_number: first.serial
	});
	if (job && !data.site && level(c, job.customer_id, job) !== "all") data.site = job.site;
	await checkOverlap(c, job?.id ?? 0, tech, data.visit_date, data.visit_time, data.duration);
	Object.assign(data, stamps(c, job, data.status));
	if (DONE.includes(data.status)) {
		for (const item of items) if (item.state === "In Progress") item.state = "Completed";
	}
	let [jobId, code] = [job?.id, job?.job_number];
	if (job) {
		if (!await c.db.set("service_jobs", {
			...data,
			version: job.version + 1
		}, "id=? AND version=?", [job.id, Number(a.version) || 0])) throw new UserError("Someone else saved this job while you were editing. Open it again to see their changes, then redo yours.");
	} else {
		code = await c.nextNumber("service_jobs", "job_number", c.cfg.job_prefix + c.today().replaceAll("-", ""));
		jobId = await c.db.add("service_jobs", {
			...data,
			job_number: code,
			created_by: c.user.username,
			created_at: c.now()
		});
	}
	const old = (await c.db.all("SELECT id FROM job_printers WHERE job_id=? ORDER BY sort_order,id", [jobId])).map((row) => row.id);
	const kept = /* @__PURE__ */ new Map();
	for (const [key, at] of position) {
		const was = /^k(\d+)$/.exec(key);
		if (was && Number(was[1]) < old.length) kept.set(at, old[Number(was[1])]);
	}
	for (const [at, item] of items.entries()) {
		item.asset = await keepAsset(c, {
			customer: data.customer_id,
			kind: item.kind,
			brand: item.brand,
			model: item.model,
			serial: item.serial,
			data: item.kept,
			clear: kept.has(at)
		});
		await expiries(c, item.asset);
	}
	await keepRows(c, "job_printers", jobId, old, kept, items.map((item, at) => ({
		printer_brand: item.brand,
		printer_model: item.model,
		serial_number: item.serial,
		sort_order: at,
		printer_status: item.state,
		printer_eta: item.eta,
		asset_id: item.asset,
		kind: item.kind.key,
		data: JSON.stringify(item.visit),
		checks: JSON.stringify(item.checks)
	})));
	const before = await linesOf(c, jobId);
	const same = /* @__PURE__ */ new Map();
	for (const row of before) {
		const at = lines.findIndex((line, i) => line.item_description === row.item_description && !same.has(i));
		if (at >= 0) same.set(at, row.id);
	}
	await keepRows(c, "estimates", jobId, before.map((row) => row.id), same, lines.map((line, at) => ({
		...line,
		sort_order: at
	})));
	if (id(a.reminder)) await c.db.run("UPDATE reminders SET result_job_id=? WHERE id=? AND status='open' AND customer_id=?", [
		jobId,
		id(a.reminder),
		data.customer_id
	]);
	await afterChange(c, jobId, before);
	await c.log(job ? "Updated job" : "New job", "Service", `${code} · ${text$1(a.customer_name, 100)} · ${data.status}${tech ? ` · ${tech}` : ""}`);
	return {
		id: jobId,
		number: code,
		done: `Job ${code} saved.`
	};
});
/** What stands on top of the printed sheet when the location has an address or number of its own. */
var paperOf = (c, one) => {
	const at = c.places.find((spot) => spot.id === placeOf$1(c, one.place_id));
	return at && c.places.length > 1 ? {
		name: at.name,
		address: at.address,
		phone: at.phone
	} : null;
};
var job = read(["service.view"], async (c, a) => {
	const raw = await jobOr(c, a.id);
	const [one, items, amounts] = [
		veilJob(c, raw),
		await itemsOf(c, raw),
		c.can("service.amounts")
	];
	const lines = await linesOf(c, raw.id);
	const cancelled = items.filter((item) => item.printer_status === "Cancelled").map((item) => item.sort_order);
	return {
		job: one,
		items,
		amounts,
		cancelled,
		lines: amounts ? lines.map((line) => ({
			...line,
			amount: round(line.quantity * line.unit_price),
			off: raw.status === "Cancelled" || cancelled.includes(line.printer_index)
		})) : [],
		payments: amounts || c.can("cashbook.view") ? await c.db.all("SELECT * FROM cashbook WHERE source_ref=? AND source_ref<>'' ORDER BY entry_date,id", [raw.job_number]) : [],
		editable: canEdit(c, raw),
		done: DONE.includes(raw.status),
		over: CLOSED.includes(raw.status),
		statuses: STATUSES,
		states: ITEM_CHOICES,
		parts: await jobParts(c, raw, lines, cancelled),
		buys: buys(c),
		remind: reminds(c, raw),
		spots: canEdit(c, raw) && c.places.length > 1 ? openPlaces(c).map(({ id: key, name }) => ({
			id: key,
			name
		})) : [],
		at: placeOf$1(c, raw.place_id),
		paper: paperOf(c, raw),
		texts: messages(c, one, items, lines),
		plans: await c.db.all("SELECT * FROM reminders WHERE job_id=? AND status='open' ORDER BY due_date", [raw.id]),
		names: await team(c),
		tax: c.cfg.tax_name,
		reveal: c.can("clients.reveal")
	};
});
var jobStatus = save(EDIT$2, async (c, a) => {
	const [status, one] = [choice(a.status, STATUSES, "status"), await jobOr(c, a.id)];
	requireEdit(c, one);
	await setStatus(c, one, status);
	await c.log("Job status", "Service", `${one.job_number}: ${one.status === "Cancelled" ? "Closed" : one.status} → ${status}`);
	return { done: `${one.job_number} is now ${status}.` };
});
/** Finishes some items of a job while the others go on. states: status by item id. */
var jobItems = save(EDIT$2, async (c, a) => {
	const one = await jobOr(c, a.id);
	requireEdit(c, one);
	const states = [];
	for (const item of await itemsOf(c, one)) {
		const state = text$1(a.states?.[item.id]) || item.printer_status;
		if (!ITEM_STATES.includes(state)) throw new UserError("Choose a status for each item.");
		states.push(state);
		if (item.id && state !== item.printer_status) await c.db.run("UPDATE job_printers SET printer_status=? WHERE id=?", [state, item.id]);
	}
	const left = states.filter((state) => state === "In Progress").length;
	if (Boolean(states.length && !left && a.close)) await setStatus(c, one, states.includes("Completed") ? "Repaired" : UNDONE);
	else {
		await c.db.run("UPDATE service_jobs SET updated_at=?, version=version+1 WHERE id=?", [c.now(), one.id]);
		await afterChange(c, one.id);
	}
	await c.log("Items updated", "Service", `${one.job_number}: ${states.filter((state) => state === "Completed").length} of ${states.length} repaired`);
	return { done: `Saved.${left ? ` ${left} still pending.` : " Everything is finished."}` };
});
/** Sends a job on to another location, which goes on with it. */
var jobMove = save(EDIT$2, async (c, a) => {
	const one = await jobOr(c, a.id);
	requireEdit(c, one);
	const to = c.places.find((spot) => spot.id === choosePlace(c, a.place, one.place_id));
	if (!to || c.places.length < 2) throw new UserError("Choose a location.");
	if (to.id === placeOf$1(c, one.place_id)) throw new UserError(`It is at ${to.name} already.`);
	await c.db.run("UPDATE service_jobs SET place_id=?, updated_at=?, version=version+1 WHERE id=?", [
		to.id,
		c.now(),
		one.id
	]);
	await c.log("Moved job", "Service", `${one.job_number}: ${placeName(c, one.place_id)} → ${to.name}`);
	return { done: `${one.job_number} is at ${to.name} now.` };
});
var jobPin = save(EDIT$2, async (c, a) => {
	const one = await jobOr(c, a.id);
	await c.db.run("UPDATE service_jobs SET pinned=?, pinned_by=? WHERE id=?", [
		one.pinned ? 0 : 1,
		one.pinned ? "" : c.user.username,
		one.id
	]);
	await c.log(one.pinned ? "Unpinned job" : "Pinned job", "Service", one.job_number);
	return { done: one.pinned ? "Unpinned." : "Pinned to the top of the list." };
});
var jobDelete = save(["service.delete"], async (c, a) => {
	const one = await jobOr(c, a.id);
	if (await c.db.one("SELECT 1 FROM cashbook WHERE source_ref=?", [one.job_number])) throw new UserError("This job has cashbook entries. Delete those first, or cancel the job instead.");
	for (const line of await linesOf(c, one.id)) if (line.taken) await putBack(c, line.product_id, line.taken, line.stock_source);
	await c.db.run("DELETE FROM reminders WHERE job_id=? AND status='open'", [one.id]);
	await c.db.run("UPDATE part_orders SET job_id=NULL, place_id=? WHERE job_id=? AND status IN ('ordered','arrived')", [one.place_id, one.id]);
	for (const table of [
		"part_orders",
		"estimates",
		"job_printers"
	]) await c.db.run(`DELETE FROM ${table} WHERE job_id=?`, [one.id]);
	await c.db.run("DELETE FROM service_jobs WHERE id=?", [one.id]);
	await c.log("Deleted job", "Service", `${one.job_number} · ${one.customer_name ?? ""}`);
	return { done: `Job ${one.job_number} deleted.` };
});
var catalog$1 = read(["service.catalog"], async (c) => ({
	rows: await c.db.all("SELECT * FROM services ORDER BY category COLLATE NOCASE,name COLLATE NOCASE"),
	kinds: active(c),
	names: Object.fromEntries(c.kinds.map((kind) => [kind.key, kind.name]))
}));
var catalogSave = save(["service.catalog"], async (c, a) => {
	const [sid, name] = [id(a.id), need(a.name, "Service name", 120)];
	const values = {
		name,
		category: text$1(a.category, 80),
		rate: number(a.rate, "Price", { blank: 0 }),
		notes: text$1(a.notes),
		kind: c.kinds.some((kind) => kind.key === a.kind) ? a.kind : "",
		remind_months: whole(a.remind_months, "Months", {
			high: 120,
			blank: 0
		})
	};
	if (await c.db.one("SELECT 1 FROM services WHERE name=? COLLATE NOCASE AND id<>?", [name, sid])) throw new UserError("That service is already in the list.");
	if (sid) await c.db.set("services", values, "id=?", [sid]);
	else await c.db.add("services", values);
	await c.log("Saved service price", "Service", name);
	return { done: `${name} saved.` };
});
var catalogDelete = save(["service.catalog"], async (c, a) => {
	const found = await c.db.one("SELECT * FROM services WHERE id=?", [id(a.id)]);
	if (!found) throw missing("service");
	await c.db.run("DELETE FROM services WHERE id=?", [found.id]);
	await c.log("Deleted service price", "Service", found.name);
	return { done: "Service removed. Existing jobs keep their prices." };
});
var findModels = read(TYPE, async (c, a) => {
	const [q, brand, kind] = [
		"q",
		"brand",
		"kind"
	].map((key) => text$1(a[key], 100).toLowerCase());
	const used = (await c.db.all("SELECT printer_brand AS b, printer_model AS m FROM job_printers WHERE printer_model<>'' AND kind=? GROUP BY 1,2 ORDER BY COUNT(*) DESC LIMIT 300", [kind])).map((row) => [row.b ?? "", row.m]);
	const [out, seen] = [[], /* @__PURE__ */ new Set()];
	for (const [b, m] of [...used, ...MODELS[kind] ?? []]) {
		const key = `${b} ${m}`.toLowerCase();
		if (seen.has(key) || brand && !b.toLowerCase().startsWith(brand) || !q.split(/\s+/).every((word) => key.includes(word))) continue;
		seen.add(key);
		out.push({
			label: m,
			note: b,
			brand: b,
			model: m
		});
		if (out.length === 12) break;
	}
	return out;
});
var findBrands = read(TYPE, async (c, a) => {
	const [q, kind] = [text$1(a.q, 100).toLowerCase(), text$1(a.kind)];
	const used = (await c.db.all("SELECT printer_brand AS b FROM job_printers WHERE printer_brand<>'' AND kind=? GROUP BY 1 ORDER BY COUNT(*) DESC LIMIT 100", [kind])).map((row) => row.b);
	return [...new Map([...used, ...(MODELS[kind] ?? []).map(([brand]) => brand)].reverse().map((brand) => [brand.toLowerCase(), brand])).values()].reverse().filter((brand) => brand.toLowerCase().includes(q)).slice(0, 10).map((label) => ({
		label,
		note: ""
	}));
});
var findSerials = read(TYPE, async (c, a) => {
	const key = serialKey(a.q);
	if (key.length < 3) return [];
	const rows = c.can("service.all") ? await c.db.all("SELECT id FROM assets WHERE serial_key LIKE ? ORDER BY id DESC LIMIT 8", [`%${key}%`]) : await findAssets(c, key);
	return Promise.all(rows.map(async (row) => {
		const asset = await getAsset(c, row.id);
		const raw = asset.customer_id ? await c.db.one("SELECT * FROM customers WHERE id=?", [asset.customer_id]) : null;
		const owner = raw && veil(c, raw, raw.id);
		return {
			label: asset.serial,
			note: `${asset.brand} ${asset.model} · ${owner ? owner.name : "no customer"}`.trim(),
			brand: asset.brand,
			model: asset.model,
			serial: asset.serial,
			kind: asset.kind,
			data: asset.data,
			customer: owner ? await c.ref(owner.id) : "",
			customer_name: owner?.name ?? "",
			phone: owner?.phone ?? "",
			veiled: owner?.veiled ?? ""
		};
	}));
});
/** What a customer brought before. Only for those who may open the customer's page, where the same list is. */
var findOwned = read(TYPE, async (c, a) => {
	const cid = c.can("contacts.view") ? await c.readRef(a.customer) : null;
	if (!cid) return [];
	const rows = await c.db.all("SELECT id FROM assets WHERE customer_id=? ORDER BY (SELECT MAX(p.job_id) FROM job_printers p WHERE p.asset_id=assets.id) DESC, id DESC LIMIT 12", [cid]);
	return Promise.all(rows.map(async (row) => {
		const asset = await getAsset(c, row.id);
		return {
			label: `${asset.brand} ${asset.model}`.trim() || kindOf(c, asset.kind).name,
			note: asset.serial ?? "",
			brand: asset.brand,
			model: asset.model,
			serial: asset.serial,
			kind: asset.kind,
			data: asset.data
		};
	}));
});
/** Services from the price list and parts from the stock, for the estimate. */
var findLines = read(["service.amounts"], async (c, a) => {
	const q = text$1(a.q, 100);
	const out = (await c.db.all("SELECT * FROM services WHERE name LIKE ? ESCAPE '\\' OR category LIKE ? ESCAPE '\\' ORDER BY name COLLATE NOCASE LIMIT 8", [like(q), like(q)])).map((row) => ({
		label: row.name,
		note: [
			row.category || "Service",
			row.rate ? c.money(row.rate) : "",
			row.remind_months ? `every ${row.remind_months} months` : ""
		].filter(Boolean).join(" · "),
		text: row.name,
		price: row.rate || "",
		product: null,
		place: ""
	}));
	if (q.length > 1) for (const row of await c.db.all(`SELECT p.*, (SELECT unit_price FROM estimates e WHERE e.product_id=p.id ORDER BY e.id DESC LIMIT 1) AS price FROM products p
    WHERE item_name LIKE ? ESCAPE '\\' OR sub_category LIKE ? ESCAPE '\\' ORDER BY quantity<=0, item_name LIMIT 10`, [like(q), like(q)])) out.push({
		label: row.item_name,
		note: row.quantity > 0 ? `Part in stock: ${row.godown_qty} Godown, ${row.office_qty} Office` : "Part, out of stock",
		text: row.item_name,
		price: row.price || "",
		product: row.id,
		place: placeFor(row)
	});
	return out;
});
/** Jobs that can be linked to a cashbook entry. */
var findJobs = read(["cashbook.create"], async (c, a) => {
	const [q, [where, params]] = [text$1(a.q, 100), reach(c)];
	const names = c.can("clients.names") ? " OR c.name LIKE ? ESCAPE '\\'" : "";
	const args = [
		...params,
		c.today(),
		like(q),
		...names ? [like(q)] : []
	];
	return (await jobRows(c, `${SELECT_JOBS} WHERE ${where} AND (sj.status NOT IN ${CLOSED_SQL} OR COALESCE(sj.actual_completion,'')>=date(?,'-7 day')) AND (sj.job_number LIKE ? ESCAPE '\\'${names}) ORDER BY sj.created_at DESC, sj.id DESC LIMIT 12`, args)).map((row) => ({
		label: row.job_number,
		note: `${row.customer_name ?? ""} · ${row.status}`,
		job: row.job_number,
		balance: c.can("service.amounts") && row.status !== "Cancelled" ? Math.max(0, round(row.total - row.received)) : ""
	}));
});
// src/core/cheque.ts
var ONES = {
	zero: 0,
	one: 1,
	two: 2,
	three: 3,
	four: 4,
	five: 5,
	six: 6,
	seven: 7,
	eight: 8,
	nine: 9,
	ten: 10,
	eleven: 11,
	twelve: 12,
	thirteen: 13,
	fourteen: 14,
	fifteen: 15,
	sixteen: 16,
	seventeen: 17,
	eighteen: 18,
	nineteen: 19,
	twenty: 20,
	thirty: 30,
	forty: 40,
	fifty: 50,
	sixty: 60,
	seventy: 70,
	eighty: 80,
	ninety: 90
};
var TIMES$1 = {
	hundred: 100,
	thousand: 1e3,
	lakh: 1e5,
	crore: 1e7
};
var WORD = [...Object.keys(ONES), ...Object.keys(TIMES$1)].join("|");
function amountOf(text) {
	const starred = /\*{1,2}\s*([\d,]+(?:\.\d{0,2})?)/.exec(text);
	const value = starred ? Number(starred[1].replaceAll(",", "")) : 0;
	if (value) return value;
	for (const pattern of [/\b(\d[\d,]{1,9})\s*\/\s*[-–=\d]/g, /\b(\d[\d,]{1,9})\s+[-–](?!\d)/g]) for (const [, digits] of text.matchAll(pattern)) {
		const found = Number(digits.replaceAll(",", ""));
		if (found > 99) return found;
	}
	const words = new RegExp(`\\b((?:(?:${WORD})\\s+)+(?:${WORD}))\\b`, "i").exec(text.replace(/\s+/g, " "));
	let [total, current] = [0, 0];
	for (const word of words?.[0].toLowerCase().split(" ") ?? []) if (word in ONES) current += ONES[word];
	else if (word === "hundred") current = (current || 1) * 100;
	else {
		total += current * TIMES$1[word];
		current = 0;
	}
	return total + current > 99 ? total + current : null;
}
var good = (year, month, date) => Number(date) >= 1 && Number(date) <= 31 && Number(month) >= 1 && Number(month) <= 12 ? `${year}-${month.padStart(2, "0")}-${date.padStart(2, "0")}` : "";
function dateOf(text) {
	const plain = /\b(\d{1,2})[/-](\d{1,2})[/-](\d{4})\b/.exec(text);
	if (plain && Number(plain[3]) >= 2015 && Number(plain[3]) <= 2040) {
		const found = good(plain[3], plain[2], plain[1]);
		if (found) return found;
	}
	const zone = text.slice(0, /valid\s+for\s+3\s+months/i.exec(text)?.index ?? text.length).split("\n").map((line) => line.trim()).filter(Boolean);
	const digits = zone.filter((line) => !/IFSC|Brn\s*:|Pdt\s*:|A\/?c\.?\s*(No\.?|Number)|\d{9,}/i.test(line) && (line.match(/\d{6,}/g) ?? []).length < 2 && !/^["|#]\s*\d/.test(line)).join("").replace(/\D/g, "");
	const year = /20[1-3]\d/.exec(digits);
	if (year) {
		const before = digits.slice(0, year.index);
		const found = before.length >= 4 ? good(year[0], before.slice(-2), before.slice(-4, -2)) : before.length === 3 ? good(year[0], before.slice(2), before.slice(0, 2)) : before.length === 2 ? good(year[0], before, "01") : "";
		if (found) return found;
	}
	const tokens = zone.filter((line) => !/\d{9,}|IFSC|Brn|Pdt/i.test(line) && (line.match(/\d{6,}/g) ?? []).length < 2).map((line) => line.replace(/[^\d\s]/g, "").replace(/\s/g, "")).filter((token) => token.length >= 1 && token.length <= 4 && !/^0+$/.test(token));
	const [years, others] = [tokens.filter((token) => /^20[1-3]\d$/.test(token)), tokens.filter((token) => !/^20[1-3]\d$/.test(token))];
	if (!years.length || !others.length) return "";
	const month = others.find((token) => /^0[1-9]$/.test(token));
	if (month) {
		const days = others.filter((token) => token !== month && Number(token) >= 1 && Number(token) <= 31).map(Number);
		return good(years[0], month, String(days.length ? Math.max(...days) : 1));
	}
	return others.length >= 2 ? good(years[0], others.at(-1), others.at(-2)) : "";
}
/** The magnetic line at the bottom begins with the number of the cheque. */
function numberOf(text, lines) {
	for (const line of lines) {
		const groups = line.match(/\d{6,}/g) ?? [];
		if (groups.length >= 2) return groups[0].slice(0, 6);
	}
	return (/["|]{1,2}\s*(\d{6,7})\s*["|]{1,2}/.exec(text) ?? /#\s*(\d{6,7})\b/.exec(text) ?? /(?:^|\D)(\d{6})(?!\d)/.exec(text))?.[1]?.slice(0, 6) ?? "";
}
var BANK = /sign|bank|bearer|valid|account|please|hdfc|sbi|icici|idbi|axis|kotak|pnb|boi|canara|union/i;
var SURE = /\b(kumar|singh|sharma|patel|gupta|jain|verma|mehta|shah|rao|mishra|yadav|chopra|khanna|malhotra|bose|nair|menon|iyer|reddy|limited|ltd|pvt|enterprises|industries|traders|associates|brothers|sons|agency|services|solutions|technologies|tech)\b/i;
var titled = (name) => name.trim().toLowerCase().replace(/\p{L}+/gu, (word) => word[0].toUpperCase() + word.slice(1));
function payorOf(text, lines) {
	const company = /\bFor\s+([A-Z][A-Za-z0-9 \t.&()]{3,60}?)(?:\n|$)/m.exec(text)?.[1];
	if (company && !BANK.test(company)) return titled(company);
	/** The name stands above the place for the signature. */
	const above = (mark, shape, not) => {
		for (const [i, line] of lines.entries()) if (mark.test(line)) {
			for (const name of [lines[i - 1], lines[i - 2]]) if (name && shape.test(name) && !not.test(name)) return titled(name);
		}
		return "";
	};
	const signed = above(/authoris[e]?[d]?\s+signat/i, /^[A-Za-z\s.&()]{3,60}$/, /sign|bank|bearer|valid|payable|transfer|clearing|cheque|rupee/i) || above(/please\s+sign|sign\s+above|sign\s+here|कृपया|हस्ताक्षर/i, /^[A-Za-z\s.]{3,40}$/, /sign|bank|bearer|valid|account|please/i);
	if (signed) return signed;
	const from = lines.findIndex((line) => /\d{9,}/.test(line));
	for (const line of from < 0 ? [] : lines.slice(from + 1)) {
		const name = line.replace(/[^A-Za-z\s.&]/g, "").trim();
		if (!/\d{9,}/.test(line) && SURE.test(line) && name.length > 3 && name.length < 60 && !/bank|branch|current|saving|payable|clearing|hdfc|sbi|icici|kotak|axis|pnb|boi|canara/i.test(name)) return titled(name);
	}
	return "";
}
function parseCheque(source) {
	const text = source.replace(/\r\n?/g, "\n");
	const lines = text.split("\n").map((line) => line.trim()).filter(Boolean);
	return {
		cheque_number: numberOf(text, lines),
		payor_name: payorOf(text, lines),
		amount: amountOf(text),
		cheque_date: dateOf(text)
	};
}
// src/calls/trade.ts
var trade_exports = /* @__PURE__ */ __exportAll({
	CHEQUE_STATES: () => CHEQUE_STATES,
	IS_CASH: () => IS_CASH,
	SALE_ITEMS: () => SALE_ITEMS,
	SIGNED: () => SIGNED,
	SOURCES: () => SOURCES,
	cashDelete: () => cashDelete,
	cashSave: () => cashSave,
	cashbook: () => cashbook,
	challan: () => challan,
	challanDelete: () => challanDelete,
	challanExcel: () => challanExcel,
	challanItem: () => challanItem,
	challanItemChange: () => challanItemChange,
	challanNew: () => challanNew,
	challanState: () => challanState,
	challans: () => challans,
	chequeDelete: () => chequeDelete,
	chequeSave: () => chequeSave,
	chequeScan: () => chequeScan,
	chequeState: () => chequeState,
	cheques: () => cheques,
	sale: () => sale,
	saleDelete: () => saleDelete,
	saleSave: () => saleSave,
	sales: () => sales
});
/** Whether something written at this time is less than a day old. */
var fresh = (c, at) => /^\d{4}-\d\d-\d\d \d\d:\d\d/.test(String(at)) && String(at).slice(0, 16) > `${addDays(c.today(), -1)} ${c.now().slice(11, 16)}`;
var mayDeleteSale = (c, sale) => c.can("sales.delete") || c.can("sales.undo") && fresh(c, sale.sale_date);
var SALE_ITEMS = "(SELECT GROUP_CONCAT(item_name||' × '||quantity, ', ') FROM sale_items WHERE sale_id=s.id) AS items";
var sales = read(["sales.view"], async (c, a) => {
	const [wheres, params] = [[shownAt(c, "s.place_id")], []];
	const [q, from, to] = [
		text$1(a.q, 200),
		day(a.from),
		day(a.to)
	];
	if (from) {
		wheres.push("s.sale_date>=?");
		params.push(from);
	}
	if (to) {
		wheres.push("s.sale_date<?");
		params.push(addDays(to, 1));
	}
	if (q) {
		wheres.push("(s.notes LIKE ? ESCAPE '\\' OR s.customer_name LIKE ? ESCAPE '\\' OR s.created_by LIKE ? ESCAPE '\\' OR EXISTS(SELECT 1 FROM sale_items i WHERE i.sale_id=s.id AND i.item_name LIKE ? ESCAPE '\\'))");
		params.push(like(q), nameLike(c, q), like(q), like(q));
	}
	const where = wheres.join(" AND ");
	return {
		...await list$1(c, `SELECT s.*, ${SALE_ITEMS} FROM sales s WHERE ${where} ORDER BY s.sale_date DESC, s.id DESC`, params, a, (row) => ({
			...hushed(c, row),
			number: shortId(row.id),
			place: placeName(c, row.place_id)
		})),
		amount: await c.db.value(`SELECT COALESCE(SUM(amount),0) FROM sales s WHERE ${where}`, params)
	};
});
var saleSave = save(["sales.create"], async (c, a) => {
	const [goods, amount] = [readGoods(a.goods), number(a.amount, "Amount", { blank: 0 })];
	if (!goods.length) throw new UserError("Add at least one product.");
	const sid = await c.db.add("sales", {
		sale_date: c.now(),
		notes: text$1(a.notes),
		customer_name: text$1(a.customer_name, 200),
		amount,
		created_by: c.user.username,
		total_items: goods.length,
		place_id: choosePlace(c, a.place_id)
	});
	for (const { product, count, place } of goods) {
		const row = await take(c, product, count, place);
		await c.db.add("sale_items", {
			sale_id: sid,
			product_id: product,
			item_name: row.item_name,
			category: row.category,
			quantity: count,
			stock_source: place
		});
	}
	await c.log("New sale", "Sales", `Sale #${shortId(sid)} · ${goods.length} item(s)`);
	return {
		id: sid,
		done: `Sale #${shortId(sid)} saved and stock updated.`
	};
});
async function saleOr(c, value) {
	const row = await c.db.one("SELECT * FROM sales WHERE id=?", [id(value)]);
	if (!row || !mayAt(c, row.place_id)) throw missing("sale");
	return row;
}
var sale = read(["sales.view"], async (c, a) => {
	const row = await saleOr(c, a.id);
	const items = await c.db.all("SELECT i.*, p.godown_qty, p.office_qty FROM sale_items i LEFT JOIN products p ON p.id=i.product_id WHERE i.sale_id=? ORDER BY i.id", [row.id]);
	const lines = [
		`*${c.cfg.company}*`,
		`Sale #${shortId(row.id)}, ${nice(row.sale_date, true)}`,
		"",
		...items.map((item) => `• ${item.item_name} × ${item.quantity}`),
		...row.amount ? ["", `*Total: ${c.money(row.amount)}*`] : []
	];
	return {
		sale: {
			...hushed(c, row),
			number: shortId(row.id),
			place: placeName(c, row.place_id)
		},
		items,
		deletable: mayDeleteSale(c, row),
		text: lines.join("\n"),
		places: PLACES
	};
});
var saleDelete = save(["sales.undo", "sales.delete"], async (c, a) => {
	const row = await saleOr(c, a.id);
	if (!mayDeleteSale(c, row)) throw new UserError("This sale is more than 24 hours old. Ask someone who can delete any sale.");
	for (const item of await c.db.all("SELECT * FROM sale_items WHERE sale_id=?", [row.id])) if (item.product_id) await putBack(c, item.product_id, item.quantity, item.stock_source);
	await c.db.run("DELETE FROM sale_items WHERE sale_id=?", [row.id]);
	await c.db.run("DELETE FROM sales WHERE id=?", [row.id]);
	await c.log("Deleted sale", "Sales", `Sale #${shortId(row.id)}, stock returned`);
	return { done: `Sale #${shortId(row.id)} deleted and stock returned.` };
});
async function challanOr(c, value, open = false) {
	const row = await c.db.one("SELECT * FROM challans WHERE id=?", [id(value)]);
	if (!row || !mayAt(c, row.place_id)) throw missing("challan");
	if (row.closed && !c.can("challan.close")) throw new UserError("This challan is closed. Only some people can open it.", "denied");
	if (row.closed && open) throw new UserError("This challan is closed. Reopen it first.");
	return row;
}
function challanFilter(c, a) {
	const [wheres, params, q] = [
		[shownAt(c, "c.place_id")],
		[],
		text$1(a.q, 200)
	];
	if (!c.can("challan.close") || (a.state ?? "open") === "open") wheres.push("c.closed=0");
	else if (a.state === "closed") wheres.push("c.closed=1");
	if (q) {
		wheres.push("(c.customer_name LIKE ? ESCAPE '\\' OR c.challan_number LIKE ? ESCAPE '\\')");
		params.push(nameLike(c, q), like(q));
	}
	return [wheres.join(" AND "), params];
}
var challans = read(["challan.view"], async (c, a) => {
	const [where, params] = challanFilter(c, a);
	return list$1(c, `SELECT c.*, (SELECT COUNT(*) FROM challan_items WHERE challan_id=c.id) AS items, (SELECT MAX(item_date||' '||item_time) FROM challan_items WHERE challan_id=c.id) AS last FROM challans c WHERE ${where} ORDER BY c.closed, COALESCE(last,c.created_at) DESC, c.id DESC`, params, a, (row) => ({
		...hushed(c, row),
		place: placeName(c, row.place_id)
	}));
});
/** The list as it is filtered on the screen, with every item, or one challan. */
var challanExcel = save(["challan.view"], async (c, a) => {
	if (a.id) {
		const row = await challanOr(c, a.id);
		return sheetFile(row.challan_number, [[
			row.challan_number,
			[
				"Date",
				"Time",
				"Item",
				"Category",
				"Quantity",
				"Added by"
			],
			await c.db.all("SELECT item_date,item_time,item_name,category,quantity,added_by FROM challan_items WHERE challan_id=? ORDER BY item_date,item_time,id", [row.id])
		]]);
	}
	c.need("reports.export");
	const [where, params] = challanFilter(c, a);
	const rows = (await c.db.all(`SELECT c.challan_number,c.customer_name,c.created_at,c.created_by,CASE c.closed WHEN 1 THEN 'Closed' ELSE 'Open' END AS state,c.closed_by,c.closed_at,i.item_name,i.category,i.sub_category,i.quantity,
    CASE i.is_custom WHEN 1 THEN 'No' WHEN 0 THEN 'Yes' END AS stock,i.item_date,i.item_time,i.added_by FROM challans c LEFT JOIN challan_items i ON i.challan_id=c.id WHERE ${where} ORDER BY c.created_at DESC,c.id,i.item_date,i.item_time,i.id`, params)).map((row) => hushed(c, row));
	await c.log("Downloaded Excel", "Challans", `${rows.length} lines`);
	return sheetFile(`challans-${c.today()}`, [[
		"Challans",
		[
			"Challan",
			"Customer",
			"Created",
			"Created by",
			"State",
			"Closed by",
			"Closed",
			"Item",
			"Category",
			"Subcategory",
			"Quantity",
			"From stock",
			"Item date",
			"Item time",
			"Added by"
		],
		rows
	]]);
});
var challanNew = save(["challan.edit"], async (c, a) => {
	const [name, code] = [need(a.customer_name, "Customer", 200), await c.nextNumber("challans", "challan_number", `CH${c.today().replaceAll("-", "")}`)];
	const cid = await c.db.add("challans", {
		challan_number: code,
		customer_name: name,
		created_by: c.user.username,
		created_at: c.now(),
		place_id: choosePlace(c, a.place_id)
	});
	await c.log("New challan", "Challans", `${code} · ${name}`);
	return {
		id: cid,
		done: `Challan ${code} created. Add the items now.`
	};
});
var mayChangeLine = (c, item) => c.can("challan.delete") || fresh(c, `${String(item.item_date ?? "").slice(0, 10)} ${item.item_time || "00:00"}`);
var challan = read(["challan.view"], async (c, a) => {
	const row = hushed(c, await challanOr(c, a.id));
	const head = [`*${c.cfg.company}*`, `Challan *${row.challan_number}*`];
	const items = (await c.db.all("SELECT * FROM challan_items WHERE challan_id=? ORDER BY item_date,item_time,id", [row.id])).map((item) => ({
		...item,
		editable: c.can("challan.edit") && !row.closed && mayChangeLine(c, item),
		text: [
			head[0],
			`${head[1]}, ${row.customer_name}`,
			`• ${item.item_name} × ${item.quantity}`,
			[nice(item.item_date), item.item_time].filter(Boolean).join(" ")
		].filter(Boolean).join("\n")
	}));
	const lines = [...head, `Customer: ${row.customer_name}`];
	let last = "";
	for (const item of items) {
		const on = String(item.item_date ?? "").slice(0, 10);
		if (on && on !== last) {
			last = on;
			lines.push("", `_${nice(on)}_`);
		}
		lines.push(`• ${item.item_name} × ${item.quantity}`);
	}
	return {
		challan: {
			...row,
			place: placeName(c, row.place_id)
		},
		items,
		text: lines.join("\n"),
		today: c.today(),
		time: c.now().slice(11, 16),
		places: PLACES
	};
});
var challanItem = save(["challan.edit"], async (c, a) => {
	const [row, product, count, place, on, at] = [
		await challanOr(c, a.id, true),
		id(a.product),
		whole(a.qty, "Quantity", { low: 1 }),
		text$1(a.place) || "godown",
		date(a.item_date, "Date"),
		clockTime(a.item_time, "Time") || c.now().slice(11, 16)
	];
	let [name, category, sub] = [
		need(a.name, "Item", 200),
		"",
		""
	];
	if (product) ({item_name: name, category, sub_category: sub} = await take(c, product, count, place));
	else if (!a.custom) throw new UserError(`“${name}” is not in your stock. Pick a product, or choose “Not from stock”.`);
	await c.db.add("challan_items", {
		challan_id: row.id,
		item_name: name,
		category,
		sub_category: sub,
		quantity: count,
		product_id: product || null,
		is_custom: product ? 0 : 1,
		item_date: on,
		item_time: at,
		added_by: c.user.username,
		stock_source: place
	});
	await c.log("Issued goods", "Challans", `${row.challan_number} · ${name} × ${count}`);
	return { done: `${name} × ${count} added.` };
});
var challanItemChange = save(["challan.edit"], async (c, a) => {
	const item = await c.db.one("SELECT * FROM challan_items WHERE id=?", [id(a.item)]);
	if (!item) throw missing("line");
	const row = await challanOr(c, item.challan_id, true);
	if (!mayChangeLine(c, item)) throw new UserError("This line is more than 24 hours old. Ask someone who can delete challans.");
	const count = a.remove ? 0 : whole(a.qty, "Quantity", { low: 1 });
	if (item.product_id && !item.is_custom) {
		if (count > item.quantity) await take(c, item.product_id, count - item.quantity, item.stock_source || "godown");
		else if (count < item.quantity) await putBack(c, item.product_id, item.quantity - count, item.stock_source);
	}
	if (a.remove) await c.db.run("DELETE FROM challan_items WHERE id=?", [item.id]);
	else await c.db.run("UPDATE challan_items SET quantity=? WHERE id=?", [count, item.id]);
	await c.log(a.remove ? "Removed challan item" : "Changed challan item", "Challans", `${row.challan_number} · ${item.item_name}: ${item.quantity} → ${count}`);
	return { done: a.remove ? "Item removed and stock returned." : "Quantity updated." };
});
var challanState = save(["challan.close"], async (c, a) => {
	const row = await challanOr(c, a.id);
	const closed = !row.closed;
	await c.db.set("challans", {
		closed,
		closed_by: closed ? c.user.username : "",
		closed_at: closed ? c.now() : ""
	}, "id=?", [row.id]);
	await c.log(closed ? "Closed challan" : "Reopened challan", "Challans", row.challan_number);
	return { done: closed ? "Challan closed." : "Challan reopened." };
});
var challanDelete = save(["challan.delete"], async (c, a) => {
	const row = await challanOr(c, a.id);
	for (const item of await c.db.all("SELECT * FROM challan_items WHERE challan_id=?", [row.id])) if (item.product_id && !item.is_custom) await putBack(c, item.product_id, item.quantity, item.stock_source);
	await c.db.run("DELETE FROM challan_items WHERE challan_id=?", [row.id]);
	await c.db.run("DELETE FROM challans WHERE id=?", [row.id]);
	await c.log("Deleted challan", "Challans", `${row.challan_number}, stock returned`);
	return { done: "Challan deleted and stock returned." };
});
var SOURCES = {
	cash: "Cash",
	upi: "UPI",
	bank: "Bank transfer",
	card: "Card",
	credit: "On credit"
};
/** Everything else, with old entry types, is cash in the drawer. */
var IS_CASH = "COALESCE(source,'') NOT IN ('upi','bank','card','credit')";
var SIGNED = "COALESCE(SUM(CASE WHEN direction='in' THEN amount ELSE -amount END),0)";
var mayDeleteCash = (c, entry) => c.can("cashbook.delete") || c.can("cashbook.undo") && entry.entry_date >= addDays(c.today(), -3);
var cashbook = read(["cashbook.view"], async (c, a) => {
	const on = day(a.date) ?? c.today();
	const here = shownAt(c, "place_id");
	const rows = await c.db.all(`SELECT * FROM cashbook WHERE entry_date=? AND ${here} ORDER BY created_at,id`, [on]);
	const goods = await c.db.all("SELECT i.*, COALESCE(p.item_name,'Deleted product') AS name FROM cashbook_inventory_items i JOIN cashbook c ON c.id=i.cashbook_id LEFT JOIN products p ON p.id=i.product_id WHERE c.entry_date=?", [on]);
	const jobs = new Map((await c.db.all("SELECT id,job_number FROM service_jobs WHERE job_number IN (SELECT source_ref FROM cashbook WHERE entry_date=?)", [on])).map((row) => [row.job_number, row.id]));
	const kind = (row) => row.source in SOURCES ? row.source : "cash";
	const sum = (direction, ...kinds) => round(rows.filter((row) => row.direction === direction && kinds.includes(kind(row))).reduce((total, row) => total + row.amount, 0));
	const account = async (where, ...kinds) => {
		const opening = round(await c.db.value(`SELECT ${SIGNED} FROM cashbook WHERE entry_date<? AND ${where} AND ${here}`, [on]));
		const [into, out] = [sum("in", ...kinds), sum("out", ...kinds)];
		return {
			opening,
			into,
			out,
			closing: round(opening + into - out)
		};
	};
	return {
		date: on,
		today: c.today(),
		before: addDays(on, -1),
		later: addDays(on, 1),
		sources: SOURCES,
		cash: await account(IS_CASH, "cash"),
		upi: await account("source='upi'", "upi"),
		bank: round(sum("in", "bank", "card") - sum("out", "bank", "card")),
		credit: round(sum("in", "credit") + sum("out", "credit")),
		entries: rows.map((row) => ({
			...row,
			kind: SOURCES[kind(row)],
			goods: goods.filter((item) => item.cashbook_id === row.id).map((item) => `${item.name} × ${item.qty_used}`).join(", "),
			job: jobs.get(row.source_ref) ?? null,
			place: placeName(c, row.place_id),
			deletable: mayDeleteCash(c, row)
		}))
	};
});
var cashSave = save(["cashbook.create"], async (c, a) => {
	const [on, what, direction, source] = [
		date(a.entry_date, "Date"),
		need(a.description, "Description", 500),
		choice(a.direction, ["in", "out"], "direction"),
		choice(a.source, Object.keys(SOURCES), "payment type")
	];
	const [amount, party, ref, goods] = [
		number(a.amount, "Amount", { blank: 0 }),
		text$1(a.credit_party, 200),
		text$1(a.source_ref, 80),
		readGoods(a.goods)
	];
	if (!amount && !goods.length) throw new UserError("Enter an amount, or add the items that were given.");
	if (source === "credit" && !party) throw new UserError("Enter who the credit is for.");
	const job = ref ? await c.db.one(`${SELECT_JOBS} WHERE sj.job_number=?`, [ref]) : null;
	if (ref && !job) throw new UserError(`There is no job ${ref}. Pick it from the list, or leave the job empty.`);
	if (job && !mayAt(c, job.place_id)) throw new UserError(`${ref} is at a location where you do not work.`);
	if (job && direction === "out" && source !== "credit" && amount > job.received) throw new UserError(`The refund is more than the ${c.money(job.received)} received for ${ref}.`);
	const eid = await c.db.add("cashbook", {
		entry_date: on,
		description: what,
		amount,
		direction,
		source,
		source_ref: ref,
		credit_party: party,
		created_by: c.user.username,
		created_at: c.now(),
		place_id: job ? job.place_id : choosePlace(c, a.place_id)
	});
	for (const { product, count, place } of goods) {
		await take(c, product, count, place);
		await c.db.add("cashbook_inventory_items", {
			cashbook_id: eid,
			product_id: product,
			qty_used: count,
			stock_source: place
		});
	}
	if (job && a.close_job && !CLOSED.includes(job.status)) {
		requireEdit(c, job);
		await setStatus(c, job, "Closed");
		await c.log("Job closed with payment", "Service", ref);
	}
	await c.log(`Money ${direction}`, "Cashbook", `${c.money(amount)} ${SOURCES[source]} · ${what}${ref ? ` · ${ref}` : ""}`);
	return { done: ref ? "Payment recorded." : "Entry saved." };
});
var cashDelete = save(["cashbook.undo", "cashbook.delete"], async (c, a) => {
	const entry = await c.db.one("SELECT * FROM cashbook WHERE id=?", [id(a.id)]);
	if (!entry || !mayAt(c, entry.place_id)) throw missing("entry");
	if (!mayDeleteCash(c, entry)) throw new UserError("This entry is more than 3 days old. Ask someone who can delete any entry.");
	let goods = await c.db.all("SELECT product_id,qty_used,stock_source FROM cashbook_inventory_items WHERE cashbook_id=?", [entry.id]);
	if (!goods.length && entry.product_id && entry.qty_used) goods = [entry];
	for (const item of goods) await putBack(c, item.product_id, item.qty_used, item.stock_source);
	await c.db.run("DELETE FROM cashbook_inventory_items WHERE cashbook_id=?", [entry.id]);
	await c.db.run("DELETE FROM cashbook WHERE id=?", [entry.id]);
	await forgetCash(c, entry.id);
	await c.log("Deleted cashbook entry", "Cashbook", `${c.money(entry.amount)} ${entry.direction} · ${entry.description}`);
	return { done: `Entry deleted.${goods.length ? " Stock returned." : ""}` };
});
var CHEQUE_STATES = {
	pending: "Pending",
	confirmed: "Received",
	bounced: "Bounced"
};
var cheques = read(["cheque.view"], async (c, a) => {
	const [q, state] = [text$1(a.q, 200), a.state in CHEQUE_STATES ? a.state : "pending"];
	const [match, params] = q ? ["(payor_name LIKE ? ESCAPE '\\' OR cheque_number LIKE ? ESCAPE '\\')", [like(q), like(q)]] : ["1=1", []];
	const where = `${match} AND ${within$1(c, "place_id")} AND ${q ? "1=1" : chosen(c, "place_id")}`;
	const totals = Object.fromEntries((await c.db.all(`SELECT status, COUNT(*) AS n, SUM(amount) AS amount FROM cheques WHERE ${where} GROUP BY status`, params)).map((row) => [row.status, {
		n: row.n,
		amount: row.amount
	}]));
	return {
		...await list$1(c, `SELECT * FROM cheques WHERE ${where} AND status=? ORDER BY cheque_date DESC, id DESC`, [...params, state], a, (row) => ({
			...row,
			place: placeName(c, row.place_id),
			place_id: placeOf$1(c, row.place_id)
		})),
		state,
		states: CHEQUE_STATES,
		totals,
		scan: Boolean(c.cfg.ocr_key) && c.can("cheque.create")
	};
});
async function chequeOr(c, value) {
	const row = await c.db.one("SELECT * FROM cheques WHERE id=?", [id(value)]);
	if (!row || !mayAt(c, row.place_id)) throw missing("cheque");
	return row;
}
var chequeSave = save(["cheque.create", "cheque.edit"], async (c, a) => {
	const cid = id(a.id);
	c.need(cid ? "cheque.edit" : "cheque.create");
	const old = cid ? await chequeOr(c, cid) : null;
	const values = {
		cheque_date: date(a.cheque_date, "Cheque date"),
		cheque_number: need(a.cheque_number, "Cheque number", 40),
		payor_name: need(a.payor_name, "Name on the cheque", 200),
		amount: number(a.amount, "Amount", { low: .01 }),
		place_id: choosePlace(c, a.place_id, old ? old.place_id : void 0)
	};
	if (await c.db.one("SELECT 1 FROM cheques WHERE cheque_number=? AND payor_name=? COLLATE NOCASE AND id<>?", [
		values.cheque_number,
		values.payor_name,
		cid
	])) throw new UserError(`Cheque ${values.cheque_number} from ${values.payor_name} is already in the register.`);
	if (cid) await c.db.set("cheques", values, "id=?", [cid]);
	else await c.db.add("cheques", {
		...values,
		entry_date: c.today(),
		entry_time: c.now().slice(11, 16),
		created_by: c.user.username,
		created_at: c.now()
	});
	await c.log(cid ? "Edited cheque" : "Added cheque", "Cheques", `${values.cheque_number} · ${values.payor_name} · ${c.money(values.amount)}`);
	return { done: "Cheque saved." };
});
var chequeState = save(["cheque.confirm"], async (c, a) => {
	const [row, state] = [await chequeOr(c, a.id), choice(a.state, Object.keys(CHEQUE_STATES), "status")];
	await c.db.set("cheques", {
		status: state,
		confirmed_by: state === "pending" ? null : c.user.username,
		confirmed_at: state === "pending" ? null : c.now()
	}, "id=?", [row.id]);
	await c.log(`Cheque ${CHEQUE_STATES[state].toLowerCase()}`, "Cheques", `${row.cheque_number} · ${row.payor_name} · ${c.money(row.amount)}`);
	return { done: `Cheque marked ${CHEQUE_STATES[state].toLowerCase()}.` };
});
var chequeDelete = save(["cheque.edit"], async (c, a) => {
	const row = await chequeOr(c, a.id);
	await c.db.run("DELETE FROM cheques WHERE id=?", [row.id]);
	await c.log("Deleted cheque", "Cheques", `${row.cheque_number} · ${row.payor_name}`);
	return { done: "Cheque deleted." };
});
/** Optional. Sends the photo to OCR.space, and only when an administrator has entered a key. */
var chequeScan = slow(["cheque.create"], async (c, a) => {
	const image = String(a.image ?? "");
	if (!c.cfg.ocr_key) throw new UserError("Cheque scanning is switched off.");
	if (!image.startsWith("data:image/") || image.length > 14e5) throw new UserError("Choose a smaller photo.");
	const body = new URLSearchParams({
		base64Image: image,
		apikey: c.cfg.ocr_key,
		language: "eng",
		detectOrientation: "true",
		scale: "true",
		OCREngine: "2"
	}).toString();
	let answer;
	try {
		answer = JSON.parse((await outside.http("https://api.ocr.space/parse/image", {
			method: "POST",
			headers: { "Content-Type": "application/x-www-form-urlencoded" },
			body
		})).body);
	} catch {
		throw new UserError("The scanning service could not be reached. Type the details instead.");
	}
	const found = (answer.ParsedResults ?? []).map((row) => row.ParsedText ?? "").join("\n").trim();
	if (answer.IsErroredOnProcessing || !found) throw new UserError("No text was found on that photo. Type the details instead.");
	return parseCheque(found);
});
// src/calls/team.ts
var team_exports = /* @__PURE__ */ __exportAll({
	STATES: () => STATES,
	attendanceDay: () => attendanceDay,
	attendanceMonth: () => attendanceMonth,
	attendanceSave: () => attendanceSave,
	card: () => card,
	checkIn: () => checkIn,
	checkOut: () => checkOut,
	distance: () => distance,
	far: () => far,
	myAttendance: () => myAttendance,
	outsideAt: () => outsideAt,
	payEntry: () => payEntry,
	payEntryDelete: () => payEntryDelete,
	payFinish: () => payFinish,
	payPaid: () => payPaid,
	payReopen: () => payReopen,
	payUnpaid: () => payUnpaid,
	payslip: () => payslip,
	salaries: () => salaries
});
var STATES = {
	present: "Present",
	late: "Late",
	half_day: "Half day",
	absent: "Absent",
	leave: "Paid leave"
};
var nameOf$1 = (user) => user.full_name || user.username;
var monthOf = (c, a) => isMonth(a.month) ? a.month : c.today().slice(0, 7);
async function person(c, value) {
	const user = await c.db.one("SELECT * FROM users WHERE id=?", [id(value)]);
	if (!user) throw missing("person");
	return user;
}
/** Without the password and other things that no screen needs. */
/** A user as others may see it. Pay is only for people who manage pay. */
function card(c, user) {
	const { password_hash: _, salary, pay_type, overtime_rate, half_day_percent, shift2_pay_rate, ...rest } = user;
	return c.can("attendance.pay") ? {
		...rest,
		salary,
		pay_type,
		overtime_rate,
		half_day_percent,
		shift2_pay_rate
	} : rest;
}
function distance(lat1, lon1, lat2, lon2) {
	const rad = Math.PI / 180;
	const h = Math.sin((lat2 - lat1) * rad / 2) ** 2 + Math.cos(lat1 * rad) * Math.cos(lat2 * rad) * Math.sin((lon2 - lon1) * rad / 2) ** 2;
	return 12742e3 * Math.asin(Math.sqrt(h));
}
var far = (metres) => metres >= 1e3 ? `${(metres / 1e3).toFixed(1)} km` : `${Math.trunc(metres)} m`;
/** The rule that counts for this request. A phone that works on the shared database, or on the web version, is not on the shop's network in any way that could be checked, so there its location decides. */
async function ruleFor(c) {
	if (c.user.field_staff) return "record";
	const rule = c.cfg.checkin_rule;
	if (rule !== "network") return rule;
	if (outside.kind === "server") return "gps";
	if (c.via !== "here") return rule;
	return Number(await c.db.value("SELECT value FROM sync_state WHERE key='num'") ?? 1) > 1 ? "gps" : rule;
}
/** Where someone may check in: places that have a spot on the map, and of the shop's locations those of this person. */
var workPlaces = async (c) => (await c.db.all("SELECT * FROM places WHERE active=1 AND radius>0 ORDER BY name")).filter((place) => !place.jobs || !c.mine || c.mine.includes(place.id));
async function whereNow(c, a) {
	const rule = await ruleFor(c);
	if (rule === "network" && c.via === "internet") throw new UserError("Check in and out from a device on the shop's network.");
	if (rule === "anywhere" || rule === "network" && !a.lat) return {
		spot: {},
		note: ""
	};
	if (a.lat === void 0 || a.lat === null || a.lat === "" || a.lon === void 0 || a.lon === null || a.lon === "") {
		if (rule === "network") return {
			spot: {},
			note: ""
		};
		throw new UserError(text$1(a.trouble, 300) || "Allow location access, so that the app can record where you are.");
	}
	const [lat, lon, acc] = [
		number(a.lat, "Location", {
			low: -90,
			high: 90
		}),
		number(a.lon, "Location", {
			low: -180,
			high: 180
		}),
		Math.trunc(number(a.acc, "Accuracy", {
			high: 1e7,
			blank: 0
		}))
	];
	if (a.mock) throw new UserError("This phone reports a made-up location. Switch off the app that does this, then try again.");
	const spot = {
		lat: Number(a.lat),
		lon: Number(a.lon),
		acc
	};
	const places = (await workPlaces(c)).map((place) => ({
		place,
		away: distance(lat, lon, place.lat, place.lon)
	})).sort((x, y) => x.away - y.away);
	if (!places.length) return {
		spot,
		note: ""
	};
	const { place, away } = places[0];
	const inside = away - Math.min(acc, 50) <= place.radius;
	Object.assign(spot, {
		dist: Math.trunc(away),
		place: inside ? place.name : ""
	});
	if (rule === "gps") {
		if (acc > Number(c.cfg.gps_accuracy)) throw new UserError(`Your location is only known to about ${acc} m. Turn on precise location or go near a window, then try again.`);
		if (!inside) throw new UserError(`You are ${far(away)} from ${place.name}. Check in and out within ${place.radius} m of it.`);
	}
	return {
		spot,
		note: inside ? place.name : `${far(away)} from ${place.name}`
	};
}
/** Whether someone checked in or out away from every place of work, and where. */
function outsideAt(record) {
	if (!record) return null;
	if (record.check_in_lat !== null && record.in_dist !== null && !record.in_place) return {
		lat: record.check_in_lat,
		lon: record.check_in_lon,
		dist: record.in_dist
	};
	if (record.out_lat !== null && record.out_dist !== null && !record.out_place) return {
		lat: record.out_lat,
		lon: record.out_lon,
		dist: record.out_dist
	};
	return null;
}
/** Today's record, or last night's when an overnight shift has not been checked out. */
async function openRecord(c, user) {
	const today = await c.db.one("SELECT * FROM attendance WHERE user_id=? AND work_date=?", [user.id, c.today()]);
	if (today) return today;
	const last = await c.db.one("SELECT * FROM attendance WHERE user_id=? AND work_date=? AND COALESCE(check_in_time,'')<>'' AND COALESCE(check_out_time,'')=''", [user.id, addDays(c.today(), -1)]);
	if (!last) return null;
	const { start, end } = timing(c, user, last.shift_no || 1);
	return end < start ? last : null;
}
var myAttendance = read(["attendance.own"], async (c, a) => {
	const [user, month] = [c.user, monthOf(c, a)];
	const records = await monthRecords(c, user.id, month);
	const rule = await ruleFor(c);
	return {
		record: await openRecord(c, user),
		month,
		before: lastMonth(month),
		later: nextMonth(month),
		current: c.today().slice(0, 7),
		title: monthName(month),
		days: await calendar(c, user, records, month),
		sum: await monthSummary(c, user, records, month),
		records: Object.values(records).sort((x, y) => x.work_date < y.work_date ? 1 : -1),
		shift1: timing(c, user, 1),
		shift2: hasShift2(user) ? timing(c, user, 2) : null,
		states: STATES,
		asks: ["gps", "record"].includes(rule),
		rule,
		field: Boolean(user.field_staff),
		today: c.today(),
		now: (await clock(c)).now.slice(11, 16),
		places: (await workPlaces(c)).map(({ name, radius }) => ({
			name,
			radius
		})),
		entries: await c.db.all("SELECT * FROM pay_entries WHERE user_id=? AND day LIKE ? ORDER BY day", [user.id, `${month}%`]),
		kinds: ENTRIES,
		slips: (await c.db.all("SELECT * FROM payslips WHERE user_id=? ORDER BY month DESC LIMIT 12", [user.id])).map((row) => ({
			month: row.month,
			title: monthName(row.month),
			net: row.net,
			paid_on: row.paid_on
		}))
	};
});
var checkIn = save(["attendance.own"], async (c, a) => {
	const [{ spot, note }, user] = [await whereNow(c, a), c.user];
	const shift = Number(a.shift) === 2 && hasShift2(user) ? 2 : 1;
	const { now, off } = await clock(c);
	const [on, at] = [now.slice(0, 10), now.slice(11)];
	const { status, late } = arrival(c, user, shift, at);
	if (await c.db.one("SELECT 1 FROM attendance WHERE user_id=? AND work_date=?", [user.id, on])) throw new UserError("You already have a record for today.");
	await c.db.add("attendance", {
		user_id: user.id,
		username: user.username,
		work_date: on,
		check_in_time: at,
		check_in_lat: spot.lat,
		check_in_lon: spot.lon,
		in_acc: spot.acc,
		in_dist: spot.dist,
		in_place: spot.place ?? "",
		status,
		delay_minutes: late,
		is_half_day: status === "half_day",
		shift_no: shift,
		clock_off: off
	});
	await c.log("Checked in", "Attendance", `${at.slice(0, 5)} · ${STATES[status]}${note && ` · ${note}`}`);
	return { done: `Checked in at ${at.slice(0, 5)}${note && `, ${note}`}.${late ? ` ${late} minutes late.` : ""}` };
});
var checkOut = save(["attendance.own"], async (c, a) => {
	const { spot, note } = await whereNow(c, a);
	const at = (await clock(c)).now.slice(11);
	const record = await openRecord(c, c.user);
	if (!record?.check_in_time) throw new UserError("You have not checked in yet.");
	if (record.check_out_time) throw new UserError("You already checked out.");
	const half = Boolean(record.is_half_day || a.half);
	await c.db.set("attendance", {
		check_out_time: at,
		work_duration_minutes: worked(record.check_in_time, at),
		is_half_day: half,
		status: half ? "half_day" : record.status,
		out_lat: spot.lat,
		out_lon: spot.lon,
		out_acc: spot.acc,
		out_dist: spot.dist,
		out_place: spot.place ?? ""
	}, "id=?", [record.id]);
	await c.log("Checked out", "Attendance", `${at.slice(0, 5)}${note && ` · ${note}`}`);
	return { done: `Checked out at ${at.slice(0, 5)}${note && `, ${note}`}.` };
});
var attendanceDay = read(["attendance.manage"], async (c, a) => {
	const on = day(a.date) ?? c.today();
	const records = Object.fromEntries((await c.db.all("SELECT * FROM attendance WHERE work_date=?", [on])).map((row) => [row.user_id, row]));
	const users = (await c.db.all("SELECT * FROM users ORDER BY username COLLATE NOCASE")).filter((user) => user.active || user.id in records);
	return {
		date: on,
		today: c.today(),
		before: addDays(on, -1),
		later: addDays(on, 1),
		states: STATES,
		holiday: (await holidays(c, on))[on] ?? "",
		people: users.map((user) => ({
			id: user.id,
			username: user.username,
			name: nameOf$1(user),
			shift2: hasShift2(user),
			field: Boolean(user.field_staff),
			record: records[user.id] ?? null
		}))
	};
});
var attendanceSave = save(["attendance.manage"], async (c, a) => {
	const [user, on] = [await person(c, a.user), date(a.date, "Date")];
	if (on > c.today()) throw new UserError("You cannot record attendance for a future day.");
	if (a.remove) {
		await c.db.run("DELETE FROM attendance WHERE user_id=? AND work_date=?", [user.id, on]);
		await c.log("Deleted attendance", "Attendance", `${user.username} · ${on}`);
		return { done: "Record deleted." };
	}
	let [start, end, state, late] = [
		clockTime(a.check_in, "Check-in"),
		clockTime(a.check_out, "Check-out"),
		text$1(a.state) || "auto",
		0
	];
	const shift = Number(a.shift) === 2 && hasShift2(user) ? 2 : 1;
	if (end && !start) throw new UserError("Enter the check-in time too.");
	if (state === "auto") {
		if (!start) throw new UserError("Enter a check-in time, or choose a status.");
		({status: state, late} = arrival(c, user, shift, start));
	} else {
		choice(state, Object.keys(STATES), "status");
		if (["absent", "leave"].includes(state)) start = end = "";
		if (start && ["late", "half_day"].includes(state)) late = Math.max(0, arrival(c, user, shift, start).late);
	}
	const data = {
		username: user.username,
		check_in_time: start && `${start}:00`,
		check_out_time: end && `${end}:00`,
		status: state,
		is_half_day: state === "half_day",
		delay_minutes: late,
		work_duration_minutes: worked(start, end),
		admin_note: text$1(a.note, 300),
		shift_no: shift
	};
	const known = await c.db.one("SELECT id FROM attendance WHERE user_id=? AND work_date=?", [user.id, on]);
	if (known) await c.db.set("attendance", data, "id=?", [known.id]);
	else await c.db.add("attendance", {
		user_id: user.id,
		work_date: on,
		...data
	});
	await c.log("Corrected attendance", "Attendance", `${user.username} · ${on} · ${STATES[state]}`);
	return { done: `Saved for ${nameOf$1(user)}.` };
});
/** The records of a month, by person. */
async function byPerson(c, month) {
	const all = {};
	for (const row of await c.db.all("SELECT * FROM attendance WHERE work_date LIKE ?", [`${month}%`])) (all[row.user_id] ??= {})[row.work_date] = row;
	return all;
}
var attendanceMonth = read(["attendance.manage"], async (c, a) => {
	const month = monthOf(c, a);
	const [records, team, pay] = [
		await byPerson(c, month),
		[],
		c.can("attendance.pay")
	];
	for (const user of await c.db.all("SELECT * FROM users ORDER BY username COLLATE NOCASE")) {
		if (!user.active && !records[user.id]) continue;
		const { earned, salary, rate, rate2, deduction, extra, overtime, ...sum } = await monthSummary(c, user, records[user.id] ?? {}, month);
		team.push({
			id: user.id,
			name: nameOf$1(user),
			sum: pay ? {
				...sum,
				earned,
				salary,
				rate,
				rate2,
				deduction,
				extra,
				overtime
			} : sum,
			days: (await calendar(c, user, records[user.id] ?? {}, month)).filter(Boolean)
		});
	}
	return {
		month,
		title: monthName(month),
		before: lastMonth(month),
		later: nextMonth(month),
		current: c.today().slice(0, 7),
		team,
		states: STATES,
		pay
	};
});
var PAID_BY = Object.fromEntries(Object.entries(SOURCES).filter(([key]) => key !== "credit"));
/** Money that left the till belongs in the cashbook too. */
var cashOut = (c, on, what, amount, source) => c.db.add("cashbook", {
	entry_date: on,
	description: what,
	amount,
	direction: "out",
	source,
	source_ref: "",
	place_id: choosePlace(c, 0),
	created_by: c.user.username,
	created_at: c.now()
});
async function stillOpen(c, user, month) {
	if (await c.db.one("SELECT 1 FROM payslips WHERE user_id=? AND month=?", [user.id, month])) throw new UserError(`The payslip for ${monthName(month)} is finished. Open it again first.`);
}
var leftOver = (month) => `Left over from ${monthName(month)}`;
var salaries = read(["attendance.pay"], async (c, a) => {
	const month = monthOf(c, a);
	const [records, has] = [await byPerson(c, month), new Set((await c.db.all("SELECT user_id FROM payslips WHERE month=?", [month])).map((row) => row.user_id))];
	const team = [];
	for (const user of await c.db.all("SELECT * FROM users ORDER BY username COLLATE NOCASE")) if (user.active || records[user.id] || has.has(user.id)) team.push({
		id: user.id,
		name: nameOf$1(user),
		type: user.pay_type || "monthly",
		slip: await slip(c, user, month, records[user.id] ?? {})
	});
	return {
		month,
		title: monthName(month),
		before: lastMonth(month),
		later: nextMonth(month),
		current: c.today().slice(0, 7),
		team,
		types: PAY_TYPES,
		total: team.reduce((sum, one) => sum + Math.max(0, one.slip.net), 0),
		paid: team.reduce((sum, one) => sum + (one.slip.done?.paid_on ? one.slip.net : 0), 0)
	};
});
function slipText(c, user, month, one) {
	const out = [
		`Payslip ${monthName(month)}`,
		nameOf$1(user),
		"",
		`Earned: ${c.money(one.earned)}`
	];
	for (const [kind, label] of Object.entries(ENTRIES)) if (one.sums?.[kind]) out.push(`${label}: ${kind === "bonus" ? "" : "-"}${c.money(one.sums[kind])}`);
	out.push(`*To pay: ${c.money(Math.max(0, one.net))}*`);
	if (one.done?.paid_on) out.push(`Paid on ${nice(one.done.paid_on)} by ${PAID_BY[one.done.paid_by] ?? one.done.paid_by}`);
	return out.join("\n");
}
var payslip = read([], async (c, a) => {
	const [user, month] = [await person(c, a.user), monthOf(c, a)];
	const mine = user.id === c.user.id && c.can("attendance.own") && await c.db.one("SELECT 1 FROM payslips WHERE user_id=? AND month=?", [user.id, month]);
	if (!c.can("attendance.pay") && !mine) throw denied();
	const one = await slip(c, user, month);
	return {
		user: {
			id: user.id,
			name: nameOf$1(user),
			phone: user.phone,
			type: user.pay_type || "monthly"
		},
		month,
		title: monthName(month),
		before: lastMonth(month),
		later: nextMonth(month),
		current: c.today().slice(0, 7),
		today: c.today(),
		slip: one,
		types: PAY_TYPES,
		entries: ENTRIES,
		manage: c.can("attendance.pay"),
		sources: PAID_BY,
		text: slipText(c, user, month, one),
		company: c.cfg.company
	};
});
var payEntry = save(["attendance.pay"], async (c, a) => {
	const [user, kind, amount, on, note] = [
		await person(c, a.user),
		choice(a.kind, Object.keys(ENTRIES), "type"),
		number(a.amount, "Amount", { low: .01 }),
		date(a.day, "Date"),
		text$1(a.note, 200)
	];
	if (on > c.today()) throw new UserError("The date is in the future.");
	await stillOpen(c, user, on.slice(0, 7));
	const cash = kind === "advance" && a.cash ? await cashOut(c, on, `Advance to ${nameOf$1(user)}${note && `, ${note}`}`, amount, choice(a.source, Object.keys(PAID_BY), "payment type", "cash")) : null;
	await c.db.add("pay_entries", {
		user_id: user.id,
		day: on,
		kind,
		amount,
		note,
		cash_id: cash,
		created_by: c.user.username,
		created_at: c.now()
	});
	await c.log("Pay entry", "Attendance", `${user.username} · ${ENTRIES[kind]} · ${c.money(amount)}`);
	return { done: `${ENTRIES[kind]}: ${c.money(amount)}.` };
});
var payEntryDelete = save(["attendance.pay"], async (c, a) => {
	const row = await c.db.one("SELECT * FROM pay_entries WHERE id=?", [id(a.id)]);
	if (!row) throw missing("entry");
	await stillOpen(c, await person(c, row.user_id), row.day.slice(0, 7));
	if (row.cash_id) await c.db.run("DELETE FROM cashbook WHERE id=?", [row.cash_id]);
	await c.db.run("DELETE FROM pay_entries WHERE id=?", [row.id]);
	await c.log("Deleted pay entry", "Attendance", `${ENTRIES[row.kind] ?? row.kind} · ${c.money(row.amount)}`);
	return { done: `Deleted.${row.cash_id ? " The cashbook entry is gone too." : ""}` };
});
/** Fixes the numbers of a month, so later corrections cannot change what was agreed. */
var payFinish = save(["attendance.pay"], async (c, a) => {
	const [user, month] = [await person(c, a.user), monthOf(c, a)];
	if (month > c.today().slice(0, 7)) throw new UserError("This month has not started yet.");
	await stillOpen(c, user, month);
	const { done: _, net: full, ...data } = await slip(c, user, month);
	let net = full;
	if (net < 0) {
		await stillOpen(c, user, nextMonth(month));
		await c.db.add("pay_entries", {
			user_id: user.id,
			day: `${nextMonth(month)}-01`,
			kind: "advance",
			amount: -net,
			note: leftOver(month),
			created_by: c.user.username,
			created_at: c.now()
		});
		data.carried = -net;
		net = 0;
	}
	await c.db.add("payslips", {
		user_id: user.id,
		month,
		data: JSON.stringify(data),
		net,
		created_by: c.user.username,
		created_at: c.now()
	});
	await c.log("Finished payslip", "Attendance", `${user.username} · ${month} · ${c.money(net)}`);
	return { done: `Payslip finished: ${c.money(net)}.` };
});
async function finished(c, a) {
	const [user, month] = [await person(c, a.user), monthOf(c, a)];
	const row = await c.db.one("SELECT * FROM payslips WHERE user_id=? AND month=?", [user.id, month]);
	if (!row) throw missing("payslip");
	return {
		user,
		month,
		row
	};
}
var payReopen = save(["attendance.pay"], async (c, a) => {
	const { user, month, row } = await finished(c, a);
	if (row.paid_on) throw new UserError("This salary is already paid. Undo the payment first.");
	if (json(row.data, {}).carried) {
		await stillOpen(c, user, nextMonth(month));
		await c.db.run("DELETE FROM pay_entries WHERE user_id=? AND day=? AND kind='advance' AND note=?", [
			user.id,
			`${nextMonth(month)}-01`,
			leftOver(month)
		]);
	}
	await c.db.run("DELETE FROM payslips WHERE id=?", [row.id]);
	await c.log("Opened payslip again", "Attendance", `${user.username} · ${month}`);
	return { done: "The payslip can be changed again." };
});
var payPaid = save(["attendance.pay"], async (c, a) => {
	const { user, month, row } = await finished(c, a);
	const [on, source] = [date(a.paid_on, "Date"), choice(a.source, Object.keys(PAID_BY), "payment type")];
	if (row.paid_on) throw new UserError("This salary is already paid.");
	const cash = a.cash && row.net ? await cashOut(c, on, `Salary ${monthName(month)}, ${nameOf$1(user)}`, row.net, source) : null;
	await c.db.set("payslips", {
		paid_on: on,
		paid_by: source,
		cash_id: cash
	}, "id=?", [row.id]);
	await c.log("Paid salary", "Attendance", `${user.username} · ${month} · ${c.money(row.net)}`);
	return { done: `${c.money(row.net)} paid to ${nameOf$1(user)}.` };
});
var payUnpaid = save(["attendance.pay"], async (c, a) => {
	const { user, month, row } = await finished(c, a);
	if (row.cash_id) await c.db.run("DELETE FROM cashbook WHERE id=?", [row.cash_id]);
	await c.db.set("payslips", {
		paid_on: "",
		paid_by: "",
		cash_id: null
	}, "id=?", [row.id]);
	await c.log("Undid salary payment", "Attendance", `${user.username} · ${month}`);
	return { done: "Marked as not paid." };
});
// src/calls/people.ts
var people_exports = /* @__PURE__ */ __exportAll({
	digest: () => digest,
	groupDelete: () => groupDelete,
	groupForm: () => groupForm,
	groupSave: () => groupSave,
	groups: () => groups,
	userDelete: () => userDelete,
	userForm: () => userForm,
	userInvite: () => userInvite,
	userPassword: () => userPassword,
	userSave: () => userSave,
	users: () => users
});
/** Only this is kept of a token, so the database does not open any door. */
var digest = (token) => hex(sha256(new TextEncoder().encode(token)));
var permsOf = async (c, uid) => {
	const other = await Ctx.open(c.db);
	await other.be({ id: uid });
	return other;
};
var within = (some, all) => [...some].every((one) => all.has(one));
async function outranks(c, uid) {
	if (c.admin) return true;
	const { perms, admin, mine } = await permsOf(c, uid);
	return !admin && within(perms, c.perms) && (!c.mine || Boolean(mine?.every((one) => c.mine.includes(one))));
}
var groupPerms = async (c, gid) => (await c.db.all("SELECT perm FROM group_permissions WHERE group_id=?", [gid])).map((row) => row.perm);
var mayGrant = async (c, group) => c.admin || group.key !== "admins" && within(await groupPerms(c, group.id), c.perms);
async function keepOneAdmin(c) {
	if (!await c.db.one("SELECT 1 FROM users u JOIN group_members m ON m.user_id=u.id JOIN user_groups_def d ON d.id=m.group_id WHERE d.key='admins' AND u.active=1")) throw new UserError("There must be at least one active administrator.");
}
async function userOr(c, value) {
	const user = await c.db.one("SELECT * FROM users WHERE id=?", [id(value)]);
	if (!user) throw missing("user");
	if (!await outranks(c, user.id)) throw new UserError(`${user.username} has more access than you. Only an administrator can change this account.`);
	return user;
}
var allGroups = (c) => c.db.all("SELECT * FROM user_groups_def ORDER BY id");
var catalog = CATALOG.map(([key, name, , items]) => ({
	key,
	name,
	items: items.map(([perm, label]) => ({
		perm,
		label
	}))
}));
var users = read(["admin.users"], async (c) => {
	const names = await c.db.all("SELECT m.user_id, d.name FROM group_members m JOIN user_groups_def d ON d.id=m.group_id ORDER BY d.id");
	const links = await c.db.all("SELECT * FROM user_places");
	const own = new Set((await c.db.all("SELECT DISTINCT user_id FROM user_permissions")).map((row) => row.user_id));
	return (await c.db.all("SELECT u.*, (SELECT MAX(last_seen) FROM signins WHERE user_id=u.id) AS seen FROM users u ORDER BY u.active DESC, u.username COLLATE NOCASE")).map((user) => ({
		...card(c, user),
		groups: names.filter((row) => row.user_id === user.id).map((row) => row.name),
		places: c.places.length > 1 && !user.all_places && !user.is_admin ? c.places.filter((one) => links.some((link) => link.user_id === user.id && link.place_id === one.id)).map((one) => one.name) : [],
		own: own.has(user.id)
	}));
});
var userForm = read(["admin.users"], async (c, a) => {
	const user = a.id ? await userOr(c, a.id) : null;
	const mine = user ? (await c.db.all("SELECT group_id FROM group_members WHERE user_id=?", [user.id])).map((row) => row.group_id) : [];
	const groups = [];
	for (const group of await allGroups(c)) groups.push({
		id: group.id,
		key: group.key,
		name: group.name,
		description: group.description,
		may: await mayGrant(c, group),
		perms: group.key === "admins" ? CATALOG.flatMap(([, , , items]) => items.map(([perm]) => perm)) : [...complete(await groupPerms(c, group.id))]
	});
	return {
		user: user && card(c, user),
		spots: c.places.length > 1 ? c.places.map((one) => ({
			id: one.id,
			name: one.name,
			type: one.type,
			active: one.active,
			may: !c.mine || c.mine.includes(one.id)
		})) : [],
		everywhere: user ? Boolean(user.all_places) : !c.mine,
		places: user ? (await c.db.all("SELECT place_id FROM user_places WHERE user_id=?", [user.id])).map((row) => row.place_id) : c.mine ?? [],
		limited: Boolean(c.mine),
		groups,
		mine,
		held: user ? [...(await permsOf(c, user.id)).perms] : [],
		own: Boolean(user && await c.db.one("SELECT 1 FROM user_permissions WHERE user_id=?", [user.id])),
		catalog,
		requires: REQUIRES,
		pay: c.can("attendance.pay"),
		types: PAY_TYPES,
		devices: user ? await c.db.all("SELECT substr(token,1,16) AS mark, device, ip, created_at, last_seen FROM signins WHERE user_id=? ORDER BY last_seen DESC", [user.id]) : [],
		me: user?.id === c.user.id,
		start: c.cfg.office_start,
		end: c.cfg.office_end
	};
});
/** What this person may do beyond, or less than, their groups. Returns what changed, for the log. */
async function ownAccess(c, a, uid, picked, before) {
	const held = [];
	for (const group of picked) held.push(...await groupPerms(c, group.id));
	const base = complete(held);
	await c.db.run("DELETE FROM user_permissions WHERE user_id=?", [uid]);
	if (picked.some((group) => group.key === "admins") || !Array.isArray(a.perms)) return "";
	const chosen = without(complete(a.perms), []);
	if (!c.admin && [...chosen, ...before].some((perm) => chosen.has(perm) !== before.has(perm) && !c.perms.has(perm))) throw new UserError("You can only give or remove permissions that you have yourself.");
	const [more, less] = [[...chosen].filter((perm) => !base.has(perm)), [...base].filter((perm) => !chosen.has(perm))];
	for (const perm of more) await c.db.run("INSERT INTO user_permissions VALUES(?,?,1)", [uid, perm]);
	for (const perm of less) await c.db.run("INSERT INTO user_permissions VALUES(?,?,0)", [uid, perm]);
	return more.length || less.length ? ` · own access: ${more.length} more, ${less.length} less` : "";
}
/** At which locations this person works. Returns it for the log. */
async function savePlaces(c, a, uid, isNew) {
	const before = isNew ? c.mine : await c.db.value("SELECT all_places FROM users WHERE id=?", [uid]) ? null : (await c.db.all("SELECT place_id FROM user_places WHERE user_id=?", [uid])).map((row) => row.place_id);
	let next = before;
	if (c.places.length > 1 && (a.all_places !== void 0 || a.places !== void 0)) {
		next = a.all_places ? null : (Array.isArray(a.places) ? a.places : []).map(Number).filter((one) => c.places.some((place) => place.id === one));
		if (next && !next.length) throw new UserError("Choose at least one location for this person, or all of them.");
		if (c.mine && (!next || [...next, ...before ?? []].some((one) => next.includes(one) !== Boolean(before?.includes(one)) && !c.mine.includes(one)))) throw new UserError("You can only give access to locations where you work yourself.");
	} else if (!isNew) return "";
	await c.db.set("users", { all_places: !next }, "id=?", [uid]);
	const old = (await c.db.all("SELECT place_id FROM user_places WHERE user_id=?", [uid])).map((row) => row.place_id);
	for (const one of old) if (!next?.includes(one)) await c.db.run("DELETE FROM user_places WHERE user_id=? AND place_id=?", [uid, one]);
	for (const one of next ?? []) if (!old.includes(one)) await c.db.run("INSERT INTO user_places(user_id,place_id) VALUES(?,?)", [uid, one]);
	return next && c.places.length > 1 ? ` · at ${c.places.filter((one) => next.includes(one.id)).map((one) => one.name).join(", ")}` : "";
}
/** `perms` is given when this person has access of their own, otherwise the groups decide. */
var userSave = save(["admin.users"], async (c, a) => {
	const user = a.id ? await userOr(c, a.id) : null;
	const groups = await allGroups(c);
	const mine = user ? (await c.db.all("SELECT group_id FROM group_members WHERE user_id=?", [user.id])).map((row) => row.group_id) : [];
	const picked = groups.filter((group) => (a.groups ?? []).includes(group.id));
	for (const group of groups) if (picked.includes(group) !== mine.includes(group.id) && !await mayGrant(c, group)) throw new UserError(`You cannot change who is in ${group.name}, because it has more access than you.`);
	if (!picked.length) throw new UserError("Choose at least one user group. It decides what this person can do.");
	const shift = Object.fromEntries([
		"custom_start",
		"custom_end",
		"shift2_start",
		"shift2_end"
	].map((key) => [key, clockTime(a[key], "Shift time") || null]));
	if (Boolean(shift.shift2_start) !== Boolean(shift.shift2_end)) throw new UserError("Enter both the start and the end of the second shift.");
	const grace = (key) => text$1(a[key]) ? whole(a[key], "Grace") : null;
	const data = {
		full_name: text$1(a.full_name, 100),
		phone: text$1(a.phone, 40),
		active: user ? Boolean(a.active) : true,
		...shift,
		field_staff: Boolean(a.field_staff),
		custom_grace: grace("custom_grace"),
		shift2_grace: grace("shift2_grace")
	};
	if (c.can("attendance.pay")) Object.assign(data, {
		salary: number(a.salary, "Salary", { blank: 0 }),
		half_day_percent: number(a.half_day_percent, "Half-day deduction", {
			high: 100,
			blank: 50
		}),
		shift2_pay_rate: number(a.shift2_pay_rate, "Second-shift pay", {
			high: 10,
			blank: 1
		}),
		pay_type: choice(a.pay_type, Object.keys(PAY_TYPES), "pay type", "monthly"),
		overtime_rate: number(a.overtime_rate, "Overtime pay", { blank: 0 })
	});
	const before = user ? (await permsOf(c, user.id)).perms : /* @__PURE__ */ new Set();
	let [uid, name, invite] = [
		user?.id,
		user?.username,
		false
	];
	if (user) {
		await c.db.set("users", data, "id=?", [uid]);
		if (!data.active) await c.db.run("DELETE FROM signins WHERE user_id=?", [uid]);
	} else {
		name = goodName$1(a.username);
		if (await c.db.one("SELECT 1 FROM users WHERE username=? COLLATE NOCASE", [name])) throw new UserError(`${name} is already taken.`);
		invite = !a.password;
		uid = await c.db.add("users", {
			...data,
			username: name,
			password_hash: invite ? "!" : await hashPassword(goodPassword(a.password, a.password2)),
			must_change: !invite,
			created_at: c.now()
		});
	}
	const chosen = picked.map((group) => group.id);
	for (const gid of mine) if (!chosen.includes(gid)) await c.db.run("DELETE FROM group_members WHERE user_id=? AND group_id=?", [uid, gid]);
	for (const gid of chosen) if (!mine.includes(gid)) await c.db.run("INSERT INTO group_members(group_id,user_id) VALUES(?,?)", [gid, uid]);
	await c.db.set("users", { is_admin: picked.some((group) => group.key === "admins") }, "id=?", [uid]);
	const own = await ownAccess(c, a, uid, picked, before) + await savePlaces(c, a, uid, !user);
	await keepOneAdmin(c);
	await c.log(user ? "Edited user" : "Added user", "Users", `${name} · ${picked.map((group) => group.name).join(", ")}${own}`);
	return {
		id: uid,
		invite,
		done: invite ? `${name} added. Now send them an invitation, so they can choose a password.` : `${name} saved.`
	};
});
var userPassword = slow(["admin.users"], async (c, a) => {
	const user = await c.db.hold(() => userOr(c, a.id));
	const hashed = await hashPassword(goodPassword(a.password, a.password2));
	await c.db.hold(() => c.db.tx(async () => {
		await c.db.set("users", {
			password_hash: hashed,
			must_change: user.id !== c.user.id
		}, "id=?", [user.id]);
		await c.db.run("DELETE FROM signins WHERE user_id=? AND token<>?", [user.id, c.signin]);
		await c.log("Reset password", "Users", user.username);
	}));
	c.db.changed();
	return { done: user.id === c.user.id ? "Password changed." : `Password set. ${user.username} must choose a new one at the next sign-in.` };
});
/** A token that lets someone choose their own password. It works once, for 48 hours. The page puts it in a link or a QR code. */
var userInvite = save(["admin.users"], async (c, a) => {
	const [user, token] = [await userOr(c, a.id), newToken(18)];
	if (!user.active) throw new UserError("Switch the account on first.");
	await c.db.run("DELETE FROM invites WHERE user_id=? OR expires<?", [user.id, c.now()]);
	await c.db.run("INSERT INTO invites VALUES(?,?,?)", [
		digest(token),
		user.id,
		moment(c.cfg.timezone, new Date(Date.now() + 1728e5))
	]);
	await c.log("Created invitation", "Users", user.username);
	return {
		token,
		username: user.username,
		name: user.full_name || user.username,
		phone: user.phone ?? "",
		company: c.cfg.company
	};
});
var userDelete = save(["admin.users"], async (c, a) => {
	const user = await userOr(c, a.id);
	if (user.id === c.user.id) throw new UserError("You cannot delete your own account.");
	for (const [table, where, params] of [
		[
			"attendance",
			"user_id=?",
			[user.id]
		],
		[
			"pay_entries",
			"user_id=?",
			[user.id]
		],
		[
			"payslips",
			"user_id=?",
			[user.id]
		],
		[
			"service_jobs",
			"technician=? OR created_by=?",
			[user.username, user.username]
		],
		[
			"cashbook",
			"created_by=?",
			[user.username]
		],
		[
			"sales",
			"created_by=?",
			[user.username]
		]
	]) if (await c.db.one(`SELECT 1 FROM ${table} WHERE ${where} LIMIT 1`, params)) throw new UserError(`${user.username} has work on record. Switch the account off instead, so the history stays.`);
	await c.db.run("DELETE FROM users WHERE id=?", [user.id]);
	await keepOneAdmin(c);
	await c.log("Deleted user", "Users", user.username);
	return { done: `${user.username} deleted.` };
});
var groups = read(["admin.groups"], async (c) => {
	const members = await c.db.all("SELECT m.group_id, u.username FROM group_members m JOIN users u ON u.id=m.user_id WHERE u.active=1 ORDER BY u.username COLLATE NOCASE");
	const out = [];
	for (const group of await allGroups(c)) {
		const held = group.key === "admins" ? null : await groupPerms(c, group.id);
		out.push({
			id: group.id,
			key: group.key,
			name: group.name,
			description: group.description,
			members: members.filter((row) => row.group_id === group.id).map((row) => row.username),
			parts: catalog.map(({ name, items }) => ({
				name,
				count: held ? items.filter(({ perm }) => held.includes(perm)).length : items.length,
				of: items.length
			})).filter((part) => part.count)
		});
	}
	return out;
});
var groupForm = read(["admin.groups"], async (c, a) => {
	const group = a.id ? await c.db.one("SELECT * FROM user_groups_def WHERE id=?", [id(a.id)]) : null;
	if (a.id && !group) throw missing("group");
	const held = await groupPerms(c, id(a.id) || id(a.copy));
	return {
		group,
		locked: group?.key === "admins",
		held: group?.key === "admins" ? catalog.flatMap((part) => part.items.map((item) => item.perm)) : held,
		catalog,
		requires: REQUIRES,
		mine: c.admin ? null : [...c.perms],
		members: group ? await c.db.all("SELECT u.id,u.username,u.full_name FROM group_members m JOIN users u ON u.id=m.user_id WHERE m.group_id=? ORDER BY u.username COLLATE NOCASE", [group.id]) : []
	};
});
var groupSave = save(["admin.groups"], async (c, a) => {
	const group = a.id ? await c.db.one("SELECT * FROM user_groups_def WHERE id=?", [id(a.id)]) : null;
	if (a.id && !group) throw missing("group");
	if (group?.key === "admins") throw new UserError("Administrators always have full access. This group cannot be changed.");
	const [picked, held, name, description] = [
		complete(a.perms ?? []),
		new Set(group ? await groupPerms(c, group.id) : []),
		need(a.name, "Group name", 60),
		text$1(a.description, 200)
	];
	if (!c.admin && [...picked, ...held].some((perm) => picked.has(perm) !== held.has(perm) && !c.perms.has(perm))) throw new UserError("You can only give or remove permissions that you have yourself.");
	if (await c.db.one("SELECT 1 FROM user_groups_def WHERE name=? COLLATE NOCASE AND id<>?", [name, group?.id ?? 0])) throw new UserError(`There is already a group called ${name}.`);
	if (group) await c.db.set("user_groups_def", {
		name,
		description
	}, "id=?", [group.id]);
	const gid = group?.id ?? await c.db.add("user_groups_def", {
		name,
		description
	});
	for (const perm of held) if (!picked.has(perm)) await c.db.run("DELETE FROM group_permissions WHERE group_id=? AND perm=?", [gid, perm]);
	for (const perm of picked) if (!held.has(perm)) await c.db.run("INSERT INTO group_permissions VALUES(?,?)", [gid, perm]);
	await c.log(group ? "Edited group" : "Added group", "Users", `${name} · ${picked.size} permissions`);
	return {
		id: gid,
		done: `${name} saved. The change applies to its members right away.`
	};
});
var groupDelete = save(["admin.groups"], async (c, a) => {
	const group = await c.db.one("SELECT * FROM user_groups_def WHERE id=?", [id(a.id)]);
	if (!group) throw missing("group");
	if (group.key === "admins") throw new UserError("The Administrators group cannot be deleted.");
	if (!await mayGrant(c, group)) throw new UserError("This group has more access than you.");
	const count = await c.db.value("SELECT COUNT(*) FROM group_members WHERE group_id=?", [group.id]);
	if (count) throw new UserError(`${group.name} still has ${count} member(s). Move them to another group first.`);
	await c.db.run("DELETE FROM user_groups_def WHERE id=?", [group.id]);
	await c.log("Deleted group", "Users", group.name);
	return { done: `${group.name} deleted.` };
});
// src/calls/account.ts
var account_exports = /* @__PURE__ */ __exportAll({
	VERSION: () => VERSION,
	account: () => account,
	accountPassword: () => accountPassword,
	appearance: () => appearance,
	hello: () => hello,
	inviteLook: () => inviteLook,
	inviteUse: () => inviteUse,
	later: () => later,
	login: () => login,
	logout: () => logout,
	placeOf: () => placeOf,
	setup: () => setup,
	shopId: () => shopId,
	signOut: () => signOut
});
var VERSION = "4.0.0";
var hasUsers = async (c) => Boolean(await c.db.one("SELECT 1 FROM users LIMIT 1"));
/** A mark of this shop's data on this device, so that others know they found the right one. */
async function shopId(c) {
	const known = await c.db.value("SELECT value FROM device WHERE key='shop'");
	if (known) return known;
	const made = newToken(9);
	await c.db.run("INSERT INTO device VALUES('shop',?)", [made]);
	return made;
}
var hello = open(read([], async (c) => ({
	app: "ease-service",
	version: VERSION,
	hosted: outside.kind === "server",
	id: await shopId(c),
	ready: await hasUsers(c),
	company: await hasUsers(c) ? c.cfg.company : "",
	trades: await hasUsers(c) ? [] : TRADES.map(([key, name, note]) => ({
		key,
		name,
		note
	}))
})));
/** Opens a sign-in for this person, and gives the token that their device keeps. Inside hold(). */
async function start(c, uid) {
	const token = newToken();
	await c.db.tx(async () => {
		await c.db.run("DELETE FROM signins WHERE last_seen<?", [addDays(c.today(), -90)]);
		await c.db.run("INSERT INTO signins VALUES(?,?,?,?,?,?)", [
			digest(token),
			uid,
			c.device,
			c.ip,
			c.now(),
			c.now()
		]);
		await c.be(await c.db.one("SELECT * FROM users WHERE id=?", [uid]));
		await c.log("Signed in", "Access", c.device);
	});
	return { token };
}
var setup = open(slow([], async (c, a) => {
	if (c.via !== "here") throw new UserError("Set up the shop on the device that keeps its data.");
	const [company, username, hashed] = [
		need(a.company, "Company name", 120),
		goodName$1(a.username),
		await hashPassword(goodPassword(a.password, a.password2))
	];
	const out = await c.db.hold(() => c.db.tx(async () => {
		if (await hasUsers(c)) throw new UserError("Setup is already finished. Sign in instead.");
		const uid = await c.db.add("users", {
			username,
			full_name: text$1(a.full_name, 100),
			password_hash: hashed,
			is_admin: 1,
			created_at: c.now()
		});
		await c.db.run("INSERT INTO group_members(group_id,user_id) SELECT id,? FROM user_groups_def WHERE key='admins'", [uid]);
		await c.save({
			company,
			...a.timezone ? { timezone: text$1(a.timezone, 60) } : {}
		});
		await choose(c, a.trades ?? []);
		return start(c, uid);
	}));
	c.db.changed();
	return {
		...out,
		done: "Your workspace is ready. Next, add your team under Users."
	};
}));
/** Wrong tries, by where they came from and for whom. */
var wrong = /* @__PURE__ */ new Map();
/** The newer internet addresses come in blocks, and a home or a phone has a whole one. It counts as one place. */
function placeOf(ip) {
	if (!ip.includes(":")) return ip;
	const [head, tail] = ip.split("::").map((part) => part ? part.split(":") : []);
	return (tail ? [
		...head,
		...Array(Math.max(0, 8 - head.length - tail.length)).fill("0"),
		...tail
	] : head).slice(0, 4).join(":");
}
var recently = (key) => (wrong.get(key) ?? []).filter((at) => Date.now() - at < 3e5);
/** Checked when there is no such person, so that the time does not tell whether there is one. */
var blank = "";
var login = open(slow([], async (c, a) => {
	const name = text$1(a.username, 60);
	const from = placeOf(c.ip);
	const key = `${from}\n${name.toLowerCase()}`;
	const [recent, all] = [recently(key), recently(from)];
	if (recent.length >= 8 || all.length >= 60) throw new UserError("Too many wrong tries. Wait 5 minutes and try again.");
	if (wrong.size > 5e3) wrong.clear();
	wrong.set(key, [...recent, Date.now()]).set(from, [...all, Date.now()]);
	const user = await c.db.hold(() => c.db.one("SELECT * FROM users WHERE username=? COLLATE NOCASE ORDER BY username=? DESC", [name, name]));
	const fits = await checkPassword(user?.password_hash ?? (blank ||= await hashPassword(newToken())), String(a.password ?? ""));
	if (!user || !fits) throw new UserError("The username or password is wrong.");
	if (!user.active) throw new UserError("This account is switched off. Ask an administrator.");
	wrong.delete(key);
	wrong.set(from, recently(from).slice(0, -1));
	const out = await c.db.hold(() => start(c, user.id));
	c.db.changed();
	return out;
}));
async function invited(c, token) {
	const row = await c.db.one("SELECT i.user_id, u.username, u.full_name FROM invites i JOIN users u ON u.id=i.user_id WHERE i.token=? AND i.expires>? AND u.active=1", [digest(text$1(token, 100)), c.now()]);
	if (!row) throw new UserError("This invitation has expired. Each one works once, for 48 hours. Ask for a new one.", "expired");
	return row;
}
var inviteLook = open(read([], async (c, a) => {
	const row = await invited(c, a.invite);
	return {
		username: row.username,
		name: row.full_name || row.username,
		company: c.cfg.company
	};
}));
var inviteUse = open(slow([], async (c, a) => {
	await c.db.hold(() => invited(c, a.invite));
	const hashed = await hashPassword(goodPassword(a.password, a.password2));
	const out = await c.db.hold(() => c.db.tx(async () => {
		const { user_id: uid } = await invited(c, a.invite);
		await c.db.set("users", {
			password_hash: hashed,
			must_change: 0
		}, "id=?", [uid]);
		await c.db.run("DELETE FROM invites WHERE user_id=?", [uid]);
		await c.db.run("DELETE FROM signins WHERE user_id=?", [uid]);
		return start(c, uid);
	}));
	c.db.changed();
	return {
		...out,
		done: "Welcome! You are signed in."
	};
}));
var logout = first(save([], async (c) => {
	await c.log("Signed out", "Access", c.device);
	await c.db.run("DELETE FROM signins WHERE token=?", [c.signin]);
	return { done: "" };
}));
var account = first(read([], async (c) => ({
	groups: (await c.db.all("SELECT d.name FROM group_members m JOIN user_groups_def d ON d.id=m.group_id WHERE m.user_id=? ORDER BY d.id", [c.user.id])).map((row) => row.name),
	devices: (await c.db.all("SELECT token, device, ip, created_at, last_seen FROM signins WHERE user_id=? ORDER BY last_seen DESC", [c.user.id])).map(({ token, ...row }) => ({
		...row,
		mark: token.slice(0, 16),
		me: token === c.signin
	}))
})));
var accountPassword = first(slow([], async (c, a) => {
	if (!await checkPassword(c.user.password_hash, String(a.current ?? ""))) throw new UserError("Your current password is wrong.");
	const hashed = await hashPassword(goodPassword(a.password, a.password2));
	await c.db.hold(() => c.db.tx(async () => {
		await c.db.set("users", {
			password_hash: hashed,
			must_change: 0
		}, "id=?", [c.user.id]);
		await c.db.run("DELETE FROM signins WHERE user_id=? AND token<>?", [c.user.id, c.signin]);
		await c.log("Changed own password", "Access");
	}));
	c.db.changed();
	return { done: "Password changed. Your other devices were signed out." };
}));
var appearance = first(save([], async (c, a) => {
	const [theme, accent] = [text$1(a.theme, 10), text$1(a.accent, 7)];
	if (![
		"auto",
		"light",
		"dark"
	].includes(theme) || accent && !/^#[0-9a-f]{6}$/i.test(accent)) throw new UserError("Choose a valid theme.");
	await c.db.set("users", {
		theme,
		accent
	}, "id=?", [c.user.id]);
	return { done: "" };
}));
/** Signs out one device: your own, or anyone's with the right for it. */
var signOut = save([], async (c, a) => {
	const row = await c.db.one("SELECT s.*, u.username FROM signins s JOIN users u ON u.id=s.user_id WHERE substr(s.token,1,16)=?", [text$1(a.mark, 16)]);
	if (!row) throw missing("sign-in");
	if (row.user_id !== c.user.id) c.need("admin.sharing", "admin.users");
	await c.db.run("DELETE FROM signins WHERE token=?", [row.token]);
	await c.log("Signed out a device", "Access", `${row.username} · ${row.device}`);
	return { done: `${row.device || "The device"} was signed out.` };
});
var later = (c, hours) => moment(c.cfg.timezone, new Date(Date.now() + hours * 36e5));
// src/calls/contacts.ts
var contacts_exports = /* @__PURE__ */ __exportAll({
	CALLS: () => CALLS$1,
	contact: () => contact,
	contactDelete: () => contactDelete,
	contactDuplicates: () => contactDuplicates,
	contactForm: () => contactForm,
	contactLog: () => contactLog,
	contactMerge: () => contactMerge,
	contactMergeForm: () => contactMergeForm,
	contactReveal: () => contactReveal,
	contactSave: () => contactSave,
	contacts: () => contacts,
	findContacts: () => findContacts
});
var CALLS$1 = [
	"Phone Call",
	"Outgoing Call",
	"Incoming Call",
	"WhatsApp",
	"Service Follow-up",
	"Estimate Discussion",
	"Visit"
];
async function rawContact(c, value) {
	const row = await c.db.one("SELECT * FROM customers WHERE id=?", [id(value)]);
	if (!row) throw missing("contact");
	return row;
}
async function devicesOf(c, cid) {
	const rows = await c.db.all(`SELECT a.id, (SELECT COUNT(*) FROM job_printers p WHERE p.asset_id=a.id) AS times,
    (SELECT MAX(j.received_date) FROM job_printers p JOIN service_jobs j ON j.id=p.job_id WHERE p.asset_id=a.id) AS last FROM assets a WHERE a.customer_id=? ORDER BY last DESC`, [cid]);
	return Promise.all(rows.map(async (row) => {
		const asset = await getAsset(c, row.id);
		return {
			...asset,
			times: row.times,
			last: row.last,
			label: assetName(c, asset),
			kind_name: kindOf(c, asset.kind).name,
			summary: assetSummary(c, asset)
		};
	}));
}
/** The start of any word in a name. */
var starts = (q) => [like(q).slice(1), `% ${like(q).slice(1)}`];
var contacts = read(["contacts.view"], async (c, a) => {
	const [q, full] = [text$1(a.q, 200), c.can("clients.contact")];
	let [where, params] = ["1=1", []];
	if (q && !full) {
		const found = await byPhone(c, q);
		where = `(c.id=? OR EXISTS(SELECT 1 FROM assets a WHERE a.customer_id=c.id AND a.serial_key=?)${q.length > 2 ? " OR c.name LIKE ? ESCAPE '\\' OR c.name LIKE ? ESCAPE '\\'" : ""})`;
		params = [
			found?.id ?? 0,
			serialKey(q) || "-",
			...q.length > 2 ? starts(q) : []
		];
	} else if (q) {
		const [fields, digits, key] = [
			[
				"c.name",
				"c.phone",
				"c.email",
				"c.address",
				"c.notes"
			],
			phoneKey(q),
			serialKey(q)
		];
		where = `(${fields.map((field) => `${field} LIKE ? ESCAPE '\\'`).join(" OR ")}${digits.length >= 5 ? ` OR ${digitsOf("c.phone")} LIKE ?` : ""}
      OR EXISTS(SELECT 1 FROM job_printers p JOIN service_jobs s ON s.id=p.job_id WHERE s.customer_id=c.id AND (p.serial_number LIKE ? ESCAPE '\\' OR p.printer_brand||' '||p.printer_model LIKE ? ESCAPE '\\'))
      OR EXISTS(SELECT 1 FROM assets a WHERE a.customer_id=c.id AND ?<>'' AND a.serial_key LIKE ?))`;
		params = [
			...fields.map(() => like(q)),
			...digits.length >= 5 ? [`%${digits}%`] : [],
			like(q),
			like(q),
			key,
			`%${key}%`
		];
	}
	if (a.show === "open") where += ` AND EXISTS(SELECT 1 FROM service_jobs WHERE customer_id=c.id AND status NOT IN ${CLOSED_SQL})`;
	else if (a.show === "devices") where += " AND EXISTS(SELECT 1 FROM assets WHERE customer_id=c.id)";
	if (!q && !full) where = "0";
	return {
		...await list$1(c, `SELECT c.*, (SELECT COUNT(*) FROM service_jobs WHERE customer_id=c.id) AS jobs, (SELECT COUNT(*) FROM service_jobs WHERE customer_id=c.id AND status NOT IN ${CLOSED_SQL}) AS open,
    (SELECT MAX(received_date) FROM service_jobs WHERE customer_id=c.id) AS last FROM customers c WHERE ${where} ORDER BY c.name COLLATE NOCASE, c.id`, params, a, (row) => veil(c, row, row.id)),
		full
	};
});
var contact = read(["contacts.view"], async (c, a) => {
	const raw = await rawContact(c, a.id);
	const [one, devices] = [veil(c, raw, raw.id), await devicesOf(c, raw.id)];
	let [history, spent] = [[], null];
	if (c.can("service.view")) {
		const [where, params] = reach(c);
		history = await jobRows(c, `${SELECT_JOBS} WHERE sj.customer_id=? AND ${where} ORDER BY sj.received_date DESC, sj.id DESC`, [raw.id, ...params]);
		if (c.can("service.amounts") && c.can("service.all")) spent = {
			billed: round(history.filter((job) => job.status !== "Cancelled").reduce((sum, job) => sum + (job.total ?? 0), 0)),
			received: round(history.reduce((sum, job) => sum + (job.received ?? 0), 0))
		};
	}
	const still = history.filter((job) => !CLOSED.includes(job.status)).length;
	/** A short summary to copy or send to a colleague. */
	const card = [
		`*${one.name}*`,
		...[
			"phone",
			"email",
			"address"
		].map((key) => one[key]).filter(Boolean),
		...devices.slice(0, 10).map((device) => device.label),
		`${history.length} jobs, ${still} open${spent ? ` · ${c.money(spent.billed)} in total` : ""}`
	].join("\n");
	return {
		contact: one,
		history,
		devices,
		spent,
		card,
		calls: CALLS$1,
		plans: c.can("reminders.view") ? await c.db.all("SELECT r.*, a.brand, a.model FROM reminders r LEFT JOIN assets a ON a.id=r.asset_id WHERE r.customer_id=? AND r.status='open' ORDER BY r.due_date", [raw.id]) : [],
		logs: await c.db.all("SELECT * FROM customer_call_logs WHERE customer_id=? ORDER BY call_date DESC,id DESC LIMIT 200", [raw.id])
	};
});
var contactForm = read(["contacts.edit"], async (c, a) => {
	const raw = await rawContact(c, a.id);
	return veil(c, raw, raw.id);
});
var contactSave = save(["contacts.edit"], async (c, a) => {
	const values = {
		name: need(a.name, "Name", 200),
		phone: text$1(a.phone, 60),
		email: text$1(a.email, 200),
		address: text$1(a.address),
		notes: text$1(a.notes)
	};
	let cid = id(a.id);
	if (cid) {
		const raw = await rawContact(c, cid);
		if (veil(c, raw, cid).veiled) {
			for (const key of [
				"phone",
				"email",
				"address"
			]) if (!values[key] || values[key].includes("•")) values[key] = raw[key];
		}
		if (!await c.db.set("customers", {
			...values,
			version: raw.version + 1
		}, "id=? AND version=?", [cid, Number(a.version) || 0])) throw new UserError("Someone else changed this contact while you were editing. Open it again and redo your change.");
	} else {
		for (const row of await c.db.all("SELECT phone FROM customers WHERE name=? COLLATE NOCASE", [values.name])) if (phoneKey(row.phone) === phoneKey(values.phone)) throw new UserError("A contact with this name and phone already exists.");
		cid = await c.db.add("customers", {
			...values,
			created_at: c.now()
		});
	}
	await c.log("Saved contact", "Contacts", values.name);
	return {
		id: cid,
		done: `${values.name} saved.`
	};
});
/** Shows the phone number and address of one customer for a quarter of an hour. The activity log keeps who looked. */
var contactReveal = save(["clients.reveal"], async (c, a) => {
	const [raw, limit] = [await rawContact(c, a.id), Number(c.cfg.reveal_limit) || 0];
	if (!opened(c, raw.id)) {
		if (limit && !c.can("clients.contact") && await shownToday(c) >= limit) throw new UserError(`You have opened ${limit} customers' details today. Ask a manager if you need more.`);
		await c.log("Showed phone and address", "Contacts", raw.name);
		c.shown.set(raw.id, Date.now());
	}
	return {};
});
var contactLog = save(["contacts.edit"], async (c, a) => {
	const [raw, kind, notes] = [
		await rawContact(c, a.id),
		choice(a.type, CALLS$1, "type"),
		need(a.notes, "Note")
	];
	await c.db.add("customer_call_logs", {
		customer_id: raw.id,
		call_date: c.now(),
		call_type: kind,
		notes,
		logged_by: c.user.username,
		created_at: c.now()
	});
	await c.log(`Logged ${kind.toLowerCase()}`, "Contacts", raw.name);
	return { done: "Note added." };
});
var contactDelete = save(["contacts.delete"], async (c, a) => {
	const raw = await rawContact(c, a.id);
	const count = await c.db.value("SELECT COUNT(*) FROM service_jobs WHERE customer_id=?", [raw.id]);
	if (count) throw new UserError(`${raw.name} has ${count} service job(s). Merge this contact into another one instead.`);
	await c.db.run("UPDATE assets SET customer_id=NULL WHERE customer_id=?", [raw.id]);
	await c.db.run("DELETE FROM customers WHERE id=?", [raw.id]);
	await c.log("Deleted contact", "Contacts", raw.name);
	return { done: `${raw.name} deleted.` };
});
var contactDuplicates = read(["contacts.merge"], async (c) => {
	const people = new Map((await c.db.all("SELECT c.*, (SELECT COUNT(*) FROM service_jobs WHERE customer_id=c.id) AS jobs FROM customers c")).map((row) => [row.id, row]));
	const [phones, serials] = [/* @__PURE__ */ new Map(), /* @__PURE__ */ new Map()];
	const put = (map, key, cid) => map.set(key, (map.get(key) ?? /* @__PURE__ */ new Set()).add(cid));
	for (const row of people.values()) if (phoneKey(row.phone).length >= 7) put(phones, phoneKey(row.phone), row.id);
	for (const row of await c.db.all("SELECT DISTINCT p.serial_number AS s, sj.customer_id AS c FROM job_printers p JOIN service_jobs sj ON sj.id=p.job_id WHERE TRIM(COALESCE(p.serial_number,''))<>'' AND sj.customer_id IS NOT NULL")) if (serialKey(row.s)) put(serials, serialKey(row.s), row.c);
	const [groups, seen] = [[], /* @__PURE__ */ new Set()];
	for (const [why, source] of [["Same phone", phones], ["Same device number", serials]]) for (const [key, ids] of source) {
		const mark = [...ids].sort((x, y) => x - y).join();
		if (ids.size < 2 || seen.has(mark)) continue;
		seen.add(mark);
		groups.push({
			why,
			key,
			people: mark.split(",").map((one) => people.get(Number(one))).filter(Boolean)
		});
	}
	return groups;
});
var contactMergeForm = read(["contacts.merge"], async (c, a) => ({
	keep: await c.db.one("SELECT * FROM customers WHERE id=?", [id(a.keep)]),
	drop: await c.db.one("SELECT * FROM customers WHERE id=?", [id(a.drop)])
}));
var contactMerge = save(["contacts.merge"], async (c, a) => {
	const [keep, drop] = [await rawContact(c, a.keep), await rawContact(c, a.drop)];
	if (keep.id === drop.id) throw new UserError("Choose two different contacts.");
	const name = need(a.name, "Name", 200);
	await c.db.set("customers", {
		name,
		phone: text$1(a.phone, 60),
		email: text$1(a.email, 200),
		address: text$1(a.address),
		notes: text$1(a.notes),
		version: keep.version + 1
	}, "id=?", [keep.id]);
	const moved = await c.db.set("service_jobs", { customer_id: keep.id }, "customer_id=?", [drop.id]);
	for (const table of [
		"customer_call_logs",
		"assets",
		"reminders"
	]) await c.db.set(table, { customer_id: keep.id }, "customer_id=?", [drop.id]);
	await c.db.run("DELETE FROM customers WHERE id=?", [drop.id]);
	await c.log("Merged contacts", "Contacts", `${drop.name} into ${name} (${moved} jobs moved)`);
	return {
		id: keep.id,
		done: `Merged. ${moved} job(s) moved.`
	};
});
var findContacts = read([
	"contacts.view",
	"service.create",
	"service.edit",
	"service.edit_all",
	"challan.edit",
	"sales.create"
], async (c, a) => {
	const q = text$1(a.q, 200);
	if (q.length < 2) return [];
	let rows;
	if (!c.can("clients.contact")) {
		const found = await byPhone(c, q);
		rows = found ? [found] : q.length > 2 && c.can("clients.names") ? await c.db.all("SELECT * FROM customers WHERE name LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\' ORDER BY name LIMIT 8", starts(q)) : [];
	} else {
		const digits = phoneKey(q);
		rows = await c.db.all(`SELECT * FROM customers WHERE name LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\' OR (?<>'' AND ${digitsOf("phone")} LIKE ?) ORDER BY name LIKE ? ESCAPE '\\' DESC, name LIMIT 10`, [
			...starts(q),
			digits.length > 2 ? digits : "",
			`%${digits}%`,
			starts(q)[0]
		]);
	}
	return Promise.all(rows.map(async (raw) => {
		const row = veil(c, raw, raw.id);
		return {
			label: row.name,
			note: row.phone || row.address || "",
			ref: await c.ref(row.id),
			name: row.name,
			phone: row.phone ?? "",
			address: row.address ?? "",
			veiled: row.veiled
		};
	}));
});
// src/calls/home.ts
var home_exports = /* @__PURE__ */ __exportAll({
	home: () => home,
	me: () => me,
	search: () => search
});
/** Who is signed in, what they may open, and how the shop calls things. Every page needs it. */
var me = first(read([], async (c) => {
	const sync = await syncStatus(c.db);
	return {
		id: c.user.id,
		username: c.user.username,
		name: c.user.full_name || c.user.username,
		admin: c.admin,
		must_change: Boolean(c.user.must_change),
		theme: c.user.theme || "auto",
		accent: c.user.accent || "",
		perms: [...c.perms].filter((perm) => c.can(perm)),
		modules: MODULES,
		thing: thing(c),
		things: thing(c, true),
		kinds: active(c).map(({ key, name, plural, serial_label }) => ({
			key,
			name,
			plural,
			serial_label
		})),
		company: c.cfg.company,
		company_phone: c.cfg.company_phone,
		paper: {
			address: c.cfg.company_address,
			email: c.cfg.company_email,
			gstin: c.cfg.gstin,
			footer: c.cfg.job_footer,
			logo: c.cfg.company_logo
		},
		currency: c.cfg.currency,
		country: c.cfg.country_code,
		tax: c.cfg.tax_name,
		zone: c.cfg.timezone,
		due: c.can("reminders.view") ? await dueCount(c) : 0,
		parts: await toOrder(c),
		/** Where this person works. With several, the screens can show one or all of them together. */
		places: openPlaces(c).map(({ id, name, type, kinds }) => ({
			id,
			name,
			type,
			kinds
		})),
		split: c.places.length > 1 && c.places.filter((one) => mayAt(c, one.id)).length > 1,
		via: c.via,
		hosted: outside.kind === "server",
		today: c.today(),
		sync: sync && {
			error: sync.error,
			stopped: sync.stopped,
			waiting: sync.waiting,
			last_ok: sync.last_ok
		}
	};
}));
var home = read([], async (c) => {
	const [today, hour, out] = [
		c.today(),
		Number(c.now().slice(11, 13)),
		{}
	];
	out.hello = hour < 12 ? "Good morning" : hour < 17 ? "Good afternoon" : "Good evening";
	if (c.can("service.view")) {
		const [where, params] = scope(c);
		out.jobs = await c.db.one(`SELECT COUNT(*) AS total, COALESCE(SUM(status='Pending'),0) AS pending, COALESCE(SUM(status='Repaired'),0) AS repaired,
      COALESCE(SUM(status='Pending' AND COALESCE(estimated_completion,'')<>'' AND estimated_completion<?),0) AS late FROM service_jobs sj WHERE ${where}`, [today, ...params]);
		out.open = (await jobRows(c, `${SELECT_JOBS} WHERE sj.status NOT IN ${CLOSED_SQL} AND ${where} ORDER BY sj.pinned DESC, sj.received_date, sj.id LIMIT 12`, params)).map((job) => ({
			...job,
			age: daysBetween(day(job.received_date) ?? today, today)
		}));
		for (const job of out.open) job.parts = await partsNote(c, job.id);
		const since = addDays(today, -13);
		const count = async (sql) => Object.fromEntries((await c.db.all(sql, [since, ...params])).map((row) => [row.day, row.n]));
		const came = await count(`SELECT received_date AS day, COUNT(*) AS n FROM service_jobs sj WHERE received_date>=? AND ${where} GROUP BY 1`);
		const went = await count(`SELECT substr(actual_completion,1,10) AS day, COUNT(*) AS n FROM service_jobs sj WHERE actual_completion>=? AND status IN ${DONE_SQL} AND ${where} GROUP BY 1`);
		out.trend = Array.from({ length: 14 }, (_, i) => addDays(since, i)).map((at) => ({
			day: at,
			label: nice(at).slice(0, -5),
			came: came[at] ?? 0,
			went: went[at] ?? 0
		}));
		out.visits = await jobRows(c, `${SELECT_JOBS} WHERE sj.visit_date=? AND sj.status NOT IN ${CLOSED_SQL} AND ${where} ORDER BY sj.visit_time`, [today, ...params]);
	}
	if (out.jobs) {
		const count = "COUNT(*) AS total, SUM(status='Pending') AS pending, SUM(status='Repaired') AS repaired, SUM(status='Pending' AND COALESCE(estimated_completion,'')<>'' AND estimated_completion<?) AS late";
		const [[all, own], [here, more]] = [reach(c), scope(c)];
		const spots = c.places.length > 1 ? await c.db.all(`SELECT ${placeKey(c, "sj.place_id")} AS id, ${count} FROM service_jobs sj WHERE sj.status NOT IN ${CLOSED_SQL} AND ${all} GROUP BY 1`, [today, ...own]) : [];
		const open = c.places.filter((one) => one.active && mayAt(c, one.id) || spots.some((row) => row.id === one.id));
		out.places = open.length > 1 ? open.map((one) => ({
			pending: 0,
			repaired: 0,
			late: 0,
			total: 0,
			...spots.find((row) => row.id === one.id),
			id: one.id,
			name: one.name,
			type: one.type
		})) : [];
		const kinds = await c.db.all(`SELECT COALESCE((SELECT p.kind FROM job_printers p WHERE p.job_id=sj.id ORDER BY p.sort_order,p.id LIMIT 1),'') AS kind, ${count} FROM service_jobs sj WHERE sj.status NOT IN ${CLOSED_SQL} AND ${here} GROUP BY 1`, [today, ...more]);
		out.kinds = kinds.length > 1 ? kinds.map((row) => ({
			...row,
			name: c.kinds.find((kind) => kind.key === row.kind)?.plural ?? "Other work"
		})).sort((x, y) => y.total - x.total) : [];
	}
	if (c.can("inventory.view")) out.stock = await c.db.one("SELECT COUNT(*) AS products, COALESCE(SUM(quantity>0 AND quantity<=low_stock_threshold),0) AS low, COALESCE(SUM(quantity<=0),0) AS empty FROM products");
	if (c.can("reminders.view")) out.due = await dueCount(c);
	out.parts = await toOrder(c);
	if (c.can("cashbook.view")) out.cash = await c.db.value(`SELECT COALESCE(SUM(CASE WHEN direction='in' THEN amount ELSE -amount END),0) FROM cashbook WHERE COALESCE(source,'') NOT IN ('upi','bank','card','credit') AND entry_date<=? AND ${shownAt(c, "place_id")}`, [today]);
	if (c.can("cheque.view")) out.cheques = await c.db.one(`SELECT COUNT(*) AS n, COALESCE(SUM(amount),0) AS amount FROM cheques WHERE status='pending' AND ${shownAt(c, "place_id")}`);
	if (c.can("sales.view")) out.sales = (await c.db.all(`SELECT s.*, ${SALE_ITEMS} FROM sales s WHERE ${shownAt(c, "s.place_id")} ORDER BY s.sale_date DESC, s.id DESC LIMIT 5`)).map((row) => hushed(c, row));
	if (c.can("attendance.manage")) out.present = await c.db.one("SELECT (SELECT COUNT(*) FROM attendance WHERE work_date=? AND check_in_time<>'') AS here, (SELECT COUNT(*) FROM users WHERE active=1) AS team", [today]);
	if (c.can("attendance.own") && (!c.admin || await c.db.one("SELECT 1 FROM attendance WHERE user_id=?", [c.user.id]))) out.mine = { day: await c.db.one("SELECT * FROM attendance WHERE user_id=? AND work_date=?", [c.user.id, today]) };
	return out;
});
/** One box for everything. Each person only gets what they may open. */
var search = read([], async (c, a) => {
	const [q, out] = [text$1(a.q, 100), []];
	if (q.length < 2) return out;
	const hit = (group, label, note, to) => {
		out.push({
			group,
			label,
			note,
			to
		});
	};
	const [key, person] = [serialKey(q), await byPhone(c, q)];
	if (c.can("service.view")) {
		const [where, params] = reach(c);
		const names = [
			"sj.job_number",
			"sj.title",
			"sj.serial_number",
			"sj.printer_brand||' '||sj.printer_model",
			...c.can("clients.names") ? ["c.name"] : []
		];
		const jobs = await jobRows(c, `${SELECT_JOBS} WHERE ${where} AND (${names.map((name) => `${name} LIKE ? ESCAPE '\\'`).join(" OR ")} OR sj.customer_id=? OR EXISTS(SELECT 1 FROM job_printers p JOIN assets a ON a.id=p.asset_id WHERE p.job_id=sj.id AND ?<>'' AND a.serial_key LIKE ?))
      ORDER BY sj.status IN ${CLOSED_SQL}, sj.received_date DESC, sj.id DESC LIMIT 6`, [
			...params,
			...names.map(() => like(q)),
			person?.id ?? 0,
			key.length > 2 ? key : "",
			`%${key}%`
		]);
		for (const job of jobs) hit("Jobs", `${job.job_number} · ${job.customer_name || "No customer"}`, `${job.status} · ${job.printer_brand ?? ""} ${job.printer_model ?? ""} · ${nice(job.received_date)}`, `/jobs/${job.id}`);
	}
	if (c.can("service.lookup")) for (const asset of (await findAssets(c, q)).slice(0, 4)) hit("Devices", assetName(c, asset), `Last here ${await lastVisit(c, asset.id) || "never"}`, `/find?q=${encodeURIComponent(asset.serial)}`);
	if (c.can("contacts.view")) {
		const rows = person ? [person] : q.length > 2 || c.can("clients.contact") ? await c.db.all("SELECT * FROM customers WHERE name LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\' ORDER BY name LIMIT 5", [like(q).slice(1), `% ${like(q).slice(1)}`]) : [];
		for (const row of rows.map((raw) => veil(c, raw, raw.id))) hit("Customers", row.name, row.phone ?? "", `/customers/${row.id}`);
	}
	if (c.can("inventory.view")) for (const row of await c.db.all("SELECT * FROM products WHERE item_name LIKE ? ESCAPE '\\' ORDER BY item_name LIMIT 5", [like(q)])) hit("Stock", row.item_name, `${row.quantity} in stock · ${row.category}`, `/stock?q=${encodeURIComponent(row.item_name)}`);
	if (c.can("challan.view")) for (const row of await c.db.all(`SELECT * FROM challans WHERE (challan_number LIKE ? ESCAPE '\\' OR customer_name LIKE ? ESCAPE '\\') AND (closed=0 OR ?) AND ${within$1(c, "place_id")} ORDER BY id DESC LIMIT 4`, [
		like(q),
		nameLike(c, q),
		c.can("challan.close")
	])) hit("Challans", `${row.challan_number} · ${hushed(c, row).customer_name}`, row.closed ? "Closed" : "Open", `/challans/${row.id}`);
	return out;
});
// src/calls/live.ts
var live_exports = /* @__PURE__ */ __exportAll({
	TUNNELS: () => TUNNELS,
	follow: () => follow,
	live: () => live,
	liveCheck: () => liveCheck,
	liveFix: () => liveFix,
	liveInvite: () => liveInvite,
	liveLink: () => liveLink,
	liveOptions: () => liveOptions,
	liveSet: () => liveSet,
	liveTunnel: () => liveTunnel,
	tunnelOf: () => tunnelOf
});
var TUNNELS = {
	cloudflare: {
		name: "Cloudflare",
		note: "No account needed. The address changes every time the app starts, so it suits a try-out.",
		address: false
	},
	tailscale: {
		name: "Tailscale",
		note: "A fixed address. Needs Tailscale on this computer, signed in to a free account.",
		address: false
	},
	ngrok: {
		name: "ngrok",
		note: "A fixed address. Needs ngrok on this computer and the address from your free ngrok account.",
		address: true
	}
};
/** The setting holds the service and, for ngrok, its address. */
var tunnelOf = (setting) => {
	const [kind = "", address = ""] = setting.split(" ");
	return {
		kind,
		address
	};
};
var follow = async (c) => {
	await outside.host?.follow(c.cfg.sharing === "1", c.cfg.sharing === "1" ? tunnelOf(c.cfg.tunnel) : {
		kind: "",
		address: ""
	});
};
/** What the QR code says. It is a web address, so the camera of a phone without the app opens it in a browser. Everything after # stays on the phone. */
function liveLink(state, invite = "") {
	const all = [...state.addresses, ...state.tunnel.address ? [state.tunnel.address] : []];
	if (!all.length) return "";
	return `${state.tunnel.address || all[0].replace(/^https:/, "http:")}/join#1.${invite || "-"}.${state.print}.${all.map((address) => address.replace(/^https:\/\//, "")).join()}`;
}
var checkCode = (print) => print.slice(0, 12).toUpperCase().replace(/(.{4})(?=.)/g, "$1 ");
var live = read(["admin.sharing"], async (c) => {
	const state = outside.host?.state() ?? null;
	return {
		can: Boolean(outside.host),
		on: c.cfg.sharing === "1",
		state,
		link: state?.on ? liveLink(state) : "",
		code: state ? checkCode(state.print) : "",
		tunnel: tunnelOf(c.cfg.tunnel),
		tunnels: TUNNELS,
		device: outside.device,
		kind: outside.kind,
		here: c.via === "here",
		devices: await c.db.all("SELECT substr(s.token,1,16) AS mark, s.device, s.ip, s.last_seen, u.username, COALESCE(NULLIF(u.full_name,''),u.username) AS name, s.token=? AS me FROM signins s JOIN users u ON u.id=s.user_id ORDER BY s.last_seen DESC", [c.signin])
	};
});
var notHosted$1 = () => {
	if (outside.kind === "server") throw new UserError("This is set on the server that runs the web version.");
};
var liveSet = slow(["admin.sharing"], async (c, a) => {
	notHosted$1();
	if (!outside.host) throw new UserError("This device cannot share its data live. Use a shared database instead.");
	await c.db.hold(async () => {
		await c.save({ sharing: a.on ? "1" : "0" });
		await c.log(`Turned live access ${a.on ? "on" : "off"}`, "Settings");
	});
	await follow(c);
	c.db.changed();
	const state = outside.host.state();
	if (a.on && state.error) throw new UserError(state.error);
	return { done: a.on ? "Live access is on." : "Live access is off. Only this device can use the app." };
});
var liveTunnel = slow(["admin.sharing"], async (c, a) => {
	notHosted$1();
	const kind = choice(a.kind, ["", ...Object.keys(TUNNELS)], "service", "");
	const address = kind && TUNNELS[kind].address ? text$1(a.address, 200).replace(/\/+$/, "").toLowerCase() : "";
	if (kind && c.cfg.sharing !== "1") throw new UserError("Turn on live access first.");
	if (kind === "ngrok" && !/^https:\/\/[a-z0-9.-]+$/.test(address)) throw new UserError("Enter your ngrok address, such as https://name.ngrok-free.dev.");
	await c.db.hold(async () => {
		await c.save({ tunnel: `${kind} ${address}`.trim() });
		await c.log(`Internet access: ${kind ? TUNNELS[kind].name : "off"}`, "Settings");
	});
	follow(c).catch(() => void 0).then(() => c.db.changed());
	return { done: kind ? "Internet access is starting. The address appears here in a moment." : "Internet access is off." };
});
/** Whether the main device stays awake, and opens the app with the system. */
var liveOptions = slow(["admin.sharing"], async (c, a) => {
	if (c.via !== "here" || !outside.host) throw new UserError("Do this on the device that shares its data.");
	await outside.host.choose({
		awake: Boolean(a.awake),
		startup: Boolean(a.startup)
	});
	c.db.changed();
	return { done: "Saved." };
});
/** A code for one colleague, who chooses a password with it. */
var liveInvite = slow(["admin.users"], async (c, a) => {
	const state = outside.host?.state();
	if (!state?.on) throw new UserError("Turn on live access first, under Settings, Live access.");
	const made = await c.db.hold(() => c.db.tx(() => userInvite.run(c, { id: a.id })));
	return {
		...made,
		link: liveLink(state, made.token)
	};
});
var liveCheck = slow(["admin.sharing"], async () => outside.host ? outside.host.check() : {
	rows: [],
	fix: false
});
var liveFix = slow(["admin.sharing"], async (c) => {
	if (c.via !== "here" || !outside.host) throw new UserError("Do this on the computer that shares its data.");
	await outside.host.fix();
	return { done: "Windows asks for permission now. Then check again." };
});
// src/calls/places.ts
var places_exports = /* @__PURE__ */ __exportAll({
	placeDelete: () => placeDelete,
	placeForm: () => placeForm,
	placeSave: () => placeSave,
	places: () => places
});
var EDIT$1 = ["admin.settings"];
/** Everything that belongs to one location. */
var HELD = [
	["service_jobs", "jobs"],
	["sales", "sales"],
	["cashbook", "cashbook entries"],
	["challans", "challans"],
	["cheques", "cheques"],
	["part_orders", "parts"]
];
async function held(c, place) {
	for (const [table, name] of HELD) {
		const n = await c.db.value(`SELECT COUNT(*) FROM ${table} WHERE ${placeKey(c, "place_id")}=?`, [place]);
		if (n) return `${n} ${name}`;
	}
	return "";
}
var people = async (c) => {
	const links = await c.db.all("SELECT user_id, place_id FROM user_places");
	return (await c.db.all("SELECT u.id, COALESCE(NULLIF(u.full_name,''),u.username) AS name, u.all_places, EXISTS(SELECT 1 FROM group_members m JOIN user_groups_def d ON d.id=m.group_id WHERE m.user_id=u.id AND d.key='admins') AS admin FROM users u WHERE u.active=1 ORDER BY name COLLATE NOCASE")).map((row) => ({
		id: row.id,
		name: row.name,
		all: Boolean(row.admin || row.all_places),
		places: links.filter((link) => link.user_id === row.id).map((link) => link.place_id)
	}));
};
var shape = (c, row) => ({
	...spotOf(row),
	jobs: Boolean(row.jobs),
	main: row.id === c.main,
	spot: row.radius > 0,
	lat: row.radius > 0 ? row.lat : null,
	lon: row.radius > 0 ? row.lon : null,
	radius: row.radius || 200
});
var places = read(EDIT$1, async (c) => {
	const [open, team] = [await c.db.all(`SELECT ${placeKey(c, "place_id")} AS id, COUNT(*) AS n FROM service_jobs WHERE status NOT IN ${CLOSED_SQL} GROUP BY 1`), await people(c)];
	return {
		types: PLACE_TYPES,
		rule: c.cfg.checkin_rule,
		company: c.cfg.company,
		rows: (await c.db.all("SELECT * FROM places ORDER BY jobs DESC, active DESC, name COLLATE NOCASE")).map((row) => ({
			...shape(c, row),
			open: open.find((one) => one.id === row.id)?.n ?? 0,
			team: team.filter((one) => one.all || one.places.includes(row.id)).map((one) => one.name),
			work: spotOf(row).kinds.map((key) => c.kinds.find((kind) => kind.key === key)?.plural ?? key)
		})).sort((x, y) => Number(y.main) - Number(x.main))
	};
});
var placeForm = read(EDIT$1, async (c, a) => {
	const row = a.id ? await c.db.one("SELECT * FROM places WHERE id=?", [id(a.id)]) : null;
	if (a.id && !row) throw missing("location");
	return {
		place: row && shape(c, row),
		/** It takes over what is in the app already. */ first: !c.places.length,
		jobs: await c.db.value("SELECT COUNT(*) FROM service_jobs"),
		company: {
			name: c.cfg.company,
			phone: c.cfg.company_phone,
			address: c.cfg.company_address
		},
		types: PLACE_TYPES,
		kinds: active(c).map(({ key, plural }) => ({
			key,
			name: plural
		})),
		team: row?.jobs ? (await people(c)).map((one) => ({
			id: one.id,
			name: one.name,
			all: one.all,
			here: one.all || one.places.includes(row.id)
		})) : [],
		users: c.can("admin.users"),
		holds: row?.jobs ? await held(c, row.id) : ""
	};
});
var placeSave = save(EDIT$1, async (c, a) => {
	const old = a.id ? await c.db.one("SELECT * FROM places WHERE id=?", [id(a.id)]) : null;
	if (a.id && !old) throw missing("location");
	const [name, jobs, on] = [
		need(a.name, "Name of the location", 80),
		a.jobs === void 0 ? Boolean(old?.jobs) : Boolean(a.jobs),
		a.active === void 0 ? Boolean(old?.active ?? 1) : Boolean(a.active)
	];
	if (await c.db.one("SELECT 1 FROM places WHERE name=? COLLATE NOCASE AND id<>?", [name, old?.id ?? 0])) throw new UserError(`There is a location with the name ${name} already.`);
	const mapped = text$1(a.lat) !== "" || text$1(a.lon) !== "";
	if (!mapped && !jobs) throw new UserError("Set the spot on the map. People check in there.");
	const degrees = (value, label, end) => {
		number(value, label, {
			low: -end,
			high: end
		});
		return Number(Number(String(value).trim()).toFixed(6));
	};
	const known = c.kinds.map((kind) => kind.key);
	const kinds = (Array.isArray(a.kinds) ? a.kinds : old ? spotOf(old).kinds : []).filter((key) => known.includes(key));
	const data = {
		name,
		lat: mapped ? degrees(a.lat, "Latitude", 90) : 0,
		lon: mapped ? degrees(a.lon, "Longitude", 180) : 0,
		radius: mapped ? whole(a.radius, "Distance", {
			low: 20,
			high: 5e4,
			blank: 200
		}) : 0,
		jobs,
		active: on,
		type: choice(a.type, Object.keys(PLACE_TYPES), "kind of location", "shop"),
		phone: text$1(a.phone ?? old?.phone, 60),
		address: text$1(a.address ?? old?.address, 600),
		kinds: kinds.length && kinds.length < active(c).length ? JSON.stringify(kinds) : ""
	};
	if (old?.jobs && (!jobs || !on) && c.places.length > 1) {
		if (old.id === c.main) throw new UserError(`${old.name} is the main location. What belongs to no other location is there, so it stays switched on.`);
		const what = jobs ? "" : await held(c, old.id);
		if (what) throw new UserError(`${old.name} has ${what}. Switch it off instead, so they stay where they are.`);
	}
	let place = old?.id;
	if (old) await c.db.set("places", data, "id=?", [place]);
	else place = await c.db.add("places", data);
	if (jobs && !c.places.length) await c.save({ main_place: String(place) });
	await c.reload();
	await c.log(old ? "Changed location" : "Added location", "Settings", name);
	return {
		id: place,
		done: `${name} saved.`
	};
});
var placeDelete = save(EDIT$1, async (c, a) => {
	const place = await c.db.one("SELECT * FROM places WHERE id=?", [id(a.id)]);
	if (!place) throw missing("location");
	if (place.jobs && c.places.length > 1) {
		if (place.id === c.main) throw new UserError(`${place.name} is the main location. Delete the others first.`);
		const what = await held(c, place.id);
		if (what) throw new UserError(`${place.name} has ${what}. Switch it off instead, so they stay where they are.`);
	}
	await c.db.run("DELETE FROM places WHERE id=?", [place.id]);
	if (String(place.id) === c.cfg.main_place) await c.save({ main_place: "" });
	await c.reload();
	await c.log("Deleted location", "Settings", place.name);
	return { done: `${place.name} deleted.` };
});
// src/calls/reminders.ts
var reminders_exports = /* @__PURE__ */ __exportAll({
	CHANNELS: () => CHANNELS,
	reminderClose: () => reminderClose,
	reminderDevices: () => reminderDevices,
	reminderForm: () => reminderForm,
	reminderMail: () => reminderMail,
	reminderMove: () => reminderMove,
	reminderSave: () => reminderSave,
	reminderSent: () => reminderSent,
	reminders: () => reminders
});
var CHANNELS = {
	whatsapp: "WhatsApp",
	sms: "SMS",
	call: "Phone call",
	email: "Email"
};
var tabs = (c) => ({
	due: `r.status='open' AND r.due_date<='${addDays(c.today(), ahead(c))}'`,
	month: `r.status='open' AND r.due_date<='${addDays(c.today(), 30)}'`,
	open: "r.status='open'",
	closed: "r.status<>'open'"
});
async function rawReminder(c, value) {
	const row = await c.db.one(`${SELECT_REMINDERS} WHERE r.id=? AND ${here(c, true)}`, [id(value)]);
	if (!row) throw missing("reminder");
	return row;
}
var reminders = read(["reminders.view"], async (c, a) => {
	const [all, q] = [tabs(c), text$1(a.q, 200)];
	const tab = a.tab in all ? a.tab : "due";
	const [where, params] = [[all[tab], here(c)], []];
	if (q) {
		const key = serialKey(q);
		where.push("(c.name LIKE ? ESCAPE '\\' OR r.title LIKE ? ESCAPE '\\' OR a.brand||' '||a.model LIKE ? ESCAPE '\\' OR (?<>'' AND a.serial_key LIKE ?))");
		params.push(like(q), like(q), like(q), key, `%${key}%`);
	}
	if (c.kinds.some((kind) => kind.key === a.kind)) {
		where.push("a.kind=?");
		params.push(a.kind);
	}
	const page = await list$1(c, `${SELECT_REMINDERS} WHERE ${where.join(" AND ")} ORDER BY r.due_date${tab === "closed" ? " DESC" : ""}, r.id`, params, a, (raw) => {
		const row = veil(c, raw, raw.customer_id, {
			name: "customer_name",
			phone: "customer_phone",
			rest: ["customer_email"]
		});
		return {
			...row,
			item: itemOf(c, raw),
			place: raw.job_place ? placeName(c, raw.job_place) : "",
			text: reminderText(c, row),
			days: daysBetween(c.today(), raw.due_date),
			unit: raw.due_reading ? readingOf(kindOf(c, raw.kind), {}).unit : "",
			mail: Boolean(raw.customer_email)
		};
	});
	const counts = {};
	for (const key of [
		"due",
		"month",
		"open"
	]) counts[key] = await c.db.value(`SELECT COUNT(*) FROM reminders r WHERE ${all[key]} AND ${here(c)}`);
	return {
		...page,
		tab,
		counts,
		ahead: ahead(c),
		kinds: active(c).map(({ key, plural }) => ({
			key,
			plural
		})),
		mail: Boolean(c.cfg.smtp_user)
	};
});
var reminderForm = read(["reminders.edit"], async (c, a) => {
	const asset = await getAsset(c, id(a.asset));
	const raw = await c.db.one("SELECT * FROM customers WHERE id=?", [asset ? asset.customer_id : id(a.customer)]);
	return {
		customer: raw && veil(c, raw, raw.id),
		ref: await c.ref(raw?.id),
		asset: asset?.id,
		devices: raw ? await devices(c, raw.id) : [],
		services: (await c.db.all("SELECT name FROM services ORDER BY name COLLATE NOCASE")).map((row) => row.name)
	};
});
var devices = async (c, cid) => (await c.db.all("SELECT * FROM assets WHERE customer_id=? ORDER BY id DESC", [cid])).map((row) => ({
	id: row.id,
	name: assetName(c, row)
}));
var reminderDevices = read(["reminders.edit"], async (c, a) => {
	const cid = await c.readRef(a.customer);
	return cid ? devices(c, cid) : [];
});
var reminderSave = save(["reminders.edit"], async (c, a) => {
	const cid = await c.readRef(a.customer, c.can("clients.contact") ? null : id(a.known));
	if (!cid || !await c.db.one("SELECT 1 FROM customers WHERE id=?", [cid])) throw new UserError("Pick a saved customer from the list.");
	const [due, title] = [date(a.due_date, "Date"), need(a.title, "What for", 120)];
	const every = (value, unit, high) => whole(value, unit, {
		high,
		blank: 0
	});
	const asset = await c.db.one("SELECT id FROM assets WHERE id=? AND customer_id=?", [id(a.asset), cid]);
	await c.db.add("reminders", {
		customer_id: cid,
		asset_id: asset?.id ?? null,
		title,
		field: "",
		due_date: due,
		repeat_months: every(a.repeat_months, "Months", 120),
		repeat_days: every(a.repeat_days, "Days", 3650),
		notes: text$1(a.notes, 500),
		created_by: c.user.username,
		created_at: c.now()
	});
	await c.log("Added reminder", "Reminders", `${title} · ${due}`);
	return { done: "Reminder saved." };
});
async function noteSent(c, row, via) {
	await markSent(c, row.id, via);
	await c.db.add("customer_call_logs", {
		customer_id: row.customer_id,
		call_date: c.now(),
		call_type: via === "whatsapp" ? "WhatsApp" : "Service Follow-up",
		notes: `Reminder by ${CHANNELS[via]}: ${row.title}, due ${nice(row.due_date)}`,
		logged_by: c.user.username,
		created_at: c.now()
	});
	await c.log("Sent reminder", "Reminders", `${row.title} · ${CHANNELS[via]}`);
}
var reminderSent = save(["reminders.view"], async (c, a) => {
	const via = choice(a.via, [
		"whatsapp",
		"sms",
		"call"
	], "way");
	await noteSent(c, await rawReminder(c, a.id), via);
	return { done: `Noted as sent by ${CHANNELS[via]}.` };
});
var reminderMail = slow(["reminders.view"], async (c, a) => {
	const row = await c.db.hold(() => rawReminder(c, a.id));
	if (!row.customer_email) throw new UserError("This customer has no email address.");
	await sendTo(c, row.customer_email, `${c.cfg.company}: ${row.title}`, reminderText(c, row));
	await c.db.hold(() => c.db.tx(() => noteSent(c, row, "email")));
	c.db.changed();
	return { done: "Email sent." };
});
var reminderMove = save(["reminders.edit"], async (c, a) => {
	const row = await rawReminder(c, a.id);
	const due = a.days ? addDays(row.due_date > c.today() ? row.due_date : c.today(), whole(a.days, "Days", {
		low: 1,
		high: 730
	})) : date(a.due_date, "Date");
	await c.db.run("UPDATE reminders SET due_date=?, status='open', closed_at='', sent_count=0 WHERE id=?", [due, row.id]);
	await c.log("Moved reminder", "Reminders", `${row.title} · ${due}`);
	return { done: `Moved to ${nice(due)}.` };
});
var reminderClose = save(["reminders.edit"], async (c, a) => {
	const [row, status] = [await rawReminder(c, a.id), a.status === "cancelled" ? "cancelled" : "done"];
	const next = await finishReminder(c, row, status);
	await c.log("Closed reminder", "Reminders", `${row.title} · ${status}`);
	return { done: status === "cancelled" ? "Marked as not needed any more." : `Done.${next ? " The next one is planned." : ""}` };
});
// src/calls/settings.ts
var settings_exports = /* @__PURE__ */ __exportAll({
	LATE: () => LATE,
	RULES: () => RULES,
	activity: () => activity,
	company: () => company,
	companySave: () => companySave,
	holidayDelete: () => holidayDelete,
	holidaySave: () => holidaySave,
	kindForm: () => kindForm,
	kindSave: () => kindSave,
	messageForm: () => messageForm,
	messageSave: () => messageSave,
	moduleSwitch: () => moduleSwitch,
	rules: () => rules,
	rulesSave: () => rulesSave,
	settingsHome: () => settingsHome,
	work: () => work,
	workSave: () => workSave,
	workSwitch: () => workSwitch
});
var EDIT = ["admin.settings"];
var RULES = {
	gps: ["At a work place", "The phone's location must be at one of your work places. Staff who are marked as working outside may be anywhere, and the place is saved."],
	record: ["Anywhere, but save the location", "Everyone must share their location. You see where they were, and nobody is stopped."],
	network: ["On the shop's network", "The device must be on the same Wi-Fi or network as the device that shares its data."],
	anywhere: ["Anywhere, without location", "Any device that can sign in."]
};
var LATE = {
	half: "Cut like a half day",
	minutes: "Cut only the late minutes",
	none: "No cut"
};
/** [key, name, what can stand in it] */
var MESSAGES = [
	[
		"msg_received",
		"Job received and details",
		"{name} {item} {job} {date} {company} {phone}",
		"Pending job under 24 hours. The job details follow this text."
	],
	[
		"msg_status",
		"Job status",
		"{name} {item} {job} {company} {status} {expected} {questions} {date} {phone}",
		"Pending job 24 hours or older."
	],
	[
		"msg_ready",
		"It is ready",
		"{name} {item} {job} {balance} {company} {phone}",
		"Repaired job."
	],
	[
		"msg_done",
		"Thank you and feedback",
		"{name} {item} {job} {review} {company} {phone}",
		"Closed job. If there is no review link, the customer is asked to reply with feedback."
	],
	[
		"msg_reminder",
		"Service reminder",
		"{name} {item} {title} {date} {company} {phone}",
		"Service due reminder."
	]
];
var COMPANY = [
	"company",
	"company_phone",
	"company_email",
	"company_address",
	"company_logo",
	"gstin",
	"job_footer",
	"timezone",
	"country_code",
	"job_prefix",
	"currency",
	"tax_name",
	"default_tax",
	"lead_days"
];
var company = read(EDIT, async (c) => ({
	values: Object.fromEntries(COMPANY.map((key) => [key, c.cfg[key]])),
	ocr_key: c.admin ? c.cfg.ocr_key : null,
	currencies: CURRENCIES,
	parts: SWITCHABLE.map((key) => ({
		key,
		name: MODULES[key],
		on: !c.off.includes(key)
	}))
}));
/** Only what was sent is changed, so a screen can save one answer at a time. */
var read1 = (a, rules) => Object.fromEntries(Object.entries(rules).filter(([key]) => key in a).map(([key, rule]) => [key, rule(a[key])]));
var plain = (value) => text$1(value, 600);
var logo = (value) => {
	if (value === "") return "";
	if (typeof value !== "string" || value.length > 7e5 || !/^data:image\/(?:png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}$/.test(value)) throw new UserError("Choose a PNG, JPEG or WebP logo up to 512 KB.");
	return value;
};
var COMPANY_RULES = {
	company: (value) => need(value, "Company name", 120),
	company_phone: plain,
	company_email: plain,
	company_address: plain,
	company_logo: logo,
	gstin: plain,
	job_footer: plain,
	timezone: (value) => {
		const zone = text$1(value, 60);
		if (!isZone(zone)) throw new UserError("Choose a time zone from the list.");
		return zone;
	},
	country_code: (value) => {
		const code = text$1(value, 10).replace(/[+ ]/g, "");
		if (!/^\d{1,4}$/.test(code)) throw new UserError("The country code is 1 to 4 digits, such as 91.");
		return code;
	},
	job_prefix: (value) => {
		const prefix = need(value, "Job number prefix", 10).toUpperCase();
		if (!/^[A-Z0-9]+$/.test(prefix)) throw new UserError("Use only letters and numbers in the job number prefix.");
		return prefix;
	},
	currency: (value) => choice(value, CURRENCIES, "currency"),
	tax_name: (value) => text$1(value, 20) || "Tax",
	default_tax: (value) => number(value, "Default tax", {
		high: 100,
		blank: 0
	}),
	lead_days: (value) => whole(value, "Turnaround days", {
		high: 365,
		blank: 0
	})
};
var companySave = save(EDIT, async (c, a) => {
	const next = read1(a, COMPANY_RULES);
	if (Array.isArray(a.parts)) next.modules_off = SWITCHABLE.filter((key) => !a.parts.includes(key)).sort().join();
	if (c.admin && a.ocr_key !== void 0) next.ocr_key = text$1(a.ocr_key, 100);
	await c.save(next);
	await c.log("Changed company settings", "Settings", Object.keys(next).filter((key) => key !== "ocr_key").join(", "));
	return { done: "Saved." };
});
/** Shows or hides one part of the app for everybody. */
var moduleSwitch = save(EDIT, async (c, a) => {
	const key = choice(a.key, SWITCHABLE, "part");
	const off = new Set(c.off);
	if (a.on) off.delete(key);
	else off.add(key);
	await c.save({ modules_off: SWITCHABLE.filter((one) => off.has(one)).sort().join() });
	await c.log("Changed company settings", "Settings", `${MODULES[key]} ${a.on ? "on" : "off"}`);
	return { done: `${MODULES[key]} is ${a.on ? "on" : "off"}.` };
});
/** The first page of the settings: every part with what is set there now. */
var settingsHome = read([
	"admin.settings",
	"admin.users",
	"admin.groups",
	"admin.sharing",
	"reports.activity"
], async (c) => {
	const out = {};
	if (c.can("admin.settings")) {
		const plan = Object.keys(DEFAULTS).filter((key) => key.startsWith("msg_") && c.cfg[key] !== DEFAULTS[key]).length;
		Object.assign(out, {
			company: [c.cfg.company, c.cfg.company_phone].filter(Boolean).join(" · "),
			places: c.places.map((one) => one.name).join(", ") || "One location",
			work: c.kinds.filter((kind) => kind.active).map((kind) => kind.plural).join(", "),
			jobs: `${c.cfg.job_prefix} · ${c.cfg.tax_name} ${Number(c.cfg.default_tax)}% · ready in ${c.cfg.lead_days || 0} days`,
			messages: `${plan ? `${plan} of your own` : "The usual texts"} · ${c.cfg.remind_ahead} days before`,
			modules: c.off.length ? `Off: ${c.off.map((key) => MODULES[key]).join(", ")}` : "Everything is on",
			attendance: `${c.cfg.office_start} to ${c.cfg.office_end} · ${RULES[c.cfg.checkin_rule]?.[0] ?? ""}`
		});
	}
	if (c.can("admin.users")) {
		const row = await c.db.one("SELECT COUNT(*) AS n, SUM(active=1) AS here FROM users");
		out.users = `${row.here} active${row.n > row.here ? `, ${row.n - row.here} switched off` : ""}`;
	}
	if (c.can("admin.groups")) out.groups = (await c.db.all("SELECT name FROM user_groups_def ORDER BY id")).map((row) => row.name).join(", ");
	if (c.can("admin.sharing")) out.live = c.cfg.sharing === "1" ? "On" : "Off";
	if (c.admin) {
		const sync = await syncStatus(c.db);
		out.shared = !sync ? "Not connected" : sync.stopped || sync.error ? "Needs a look" : `Connected${sync.waiting ? `, ${sync.waiting} to send` : ""}`;
		const last = (await outside.files.list().catch(() => [])).map((file) => /^ease-(\d{4})(\d\d)(\d\d)-/.exec(file.name)).filter((found) => found !== null).map(([, y, m, d]) => `${y}-${m}-${d}`).sort().at(-1);
		out.backup = last ? `Last one ${nice(last)}` : "No copy yet";
	}
	if (c.can("reports.activity")) out.activity = "Who did what, and when";
	return out;
});
var TIMES = [
	"checkin_rule",
	"gps_accuracy",
	"late_cut",
	"overtime_after",
	"office_start",
	"office_end",
	"grace",
	"half_day_after",
	"weekly_off"
];
var rules = read(EDIT, async (c) => ({
	values: Object.fromEntries(TIMES.map((key) => [key, c.cfg[key]])),
	days: DAYS,
	rules: RULES,
	late: LATE,
	places: (await c.db.all("SELECT name FROM places WHERE active=1 AND radius>0 ORDER BY name")).map((row) => row.name),
	holidays: await c.db.all("SELECT * FROM holidays WHERE day>=? ORDER BY day", [`${c.today().slice(0, 4)}-01-01`])
}));
var TIME_RULES = {
	checkin_rule: (value) => choice(value, Object.keys(RULES), "check-in rule"),
	gps_accuracy: (value) => whole(value, "Accuracy", {
		low: 10,
		high: 1e5,
		blank: 200
	}),
	late_cut: (value) => choice(value, Object.keys(LATE), "rule for late arrivals", "half"),
	overtime_after: (value) => whole(value, "Overtime", {
		high: 600,
		blank: 30
	}),
	office_start: (value) => clockTime(value, "Start") || "09:30",
	office_end: (value) => clockTime(value, "End") || "18:30",
	grace: (value) => whole(value, "Grace", { blank: 15 }),
	half_day_after: (value) => whole(value, "Half-day limit", {
		low: 1,
		blank: 120
	}),
	weekly_off: (value) => whole(value, "Weekly day off", {
		high: 6,
		blank: 6
	})
};
var rulesSave = save(EDIT, async (c, a) => {
	const next = read1(a, TIME_RULES);
	await c.save(next);
	await c.log("Changed attendance settings", "Settings", Object.keys(next).join(", "));
	return { done: "Saved." };
});
var holidaySave = save(EDIT, async (c, a) => {
	const at = date(a.day, "Date");
	await c.db.run("INSERT INTO holidays VALUES(?,?) ON CONFLICT(day) DO UPDATE SET name=excluded.name", [at, need(a.name, "Name", 80)]);
	await c.log("Changed holidays", "Settings", at);
	return { done: "Holiday saved." };
});
var holidayDelete = save(EDIT, async (c, a) => {
	await c.db.run("DELETE FROM holidays WHERE day=?", [date(a.day, "Date")]);
	await c.log("Changed holidays", "Settings", a.day);
	return { done: "Holiday deleted." };
});
var work = read(EDIT, async (c) => {
	const used = Object.fromEntries((await c.db.all("SELECT kind, COUNT(*) AS n FROM assets GROUP BY kind")).map((row) => [row.kind, row.n]));
	return c.kinds.map((kind) => ({
		key: kind.key,
		name: kind.name,
		plural: kind.plural,
		on: Boolean(kind.active),
		used: used[kind.key] ?? 0,
		fields: kind.fields.map((field) => field.label)
	}));
});
var workSave = save(EDIT, async (c, a) => {
	const on = c.kinds.filter((kind) => (a.kinds ?? []).includes(kind.key));
	if (!on.length) throw new UserError("Leave at least one switched on.");
	for (const kind of c.kinds) if (Boolean(kind.active) !== on.includes(kind)) await c.db.set("asset_kinds", { active: on.includes(kind) }, "key=?", [kind.key]);
	await c.log("Changed what the shop works on", "Settings", on.map((kind) => kind.name).join(", "));
	await c.reload();
	return { done: "Saved." };
});
/** Switches one kind on or off. */
var workSwitch = save(EDIT, async (c, a) => {
	const kind = c.kinds.find((one) => one.key === a.key);
	if (!kind) throw missing("kind of item");
	if (!a.on && !c.kinds.some((one) => one.active && one !== kind)) throw new UserError("Leave at least one switched on.");
	await c.db.set("asset_kinds", { active: Boolean(a.on) }, "key=?", [kind.key]);
	await c.log("Changed what the shop works on", "Settings", `${kind.name} ${a.on ? "on" : "off"}`);
	await c.reload();
	return { done: `${kind.plural} ${a.on ? "are on" : "are off"}.` };
});
var kindForm = read(EDIT, async (c, a) => {
	const kind = a.key ? c.kinds.find((one) => one.key === a.key) : null;
	if (a.key && !kind) throw missing("kind of item");
	return {
		kind: kind ?? null,
		types: TYPES
	};
});
/** `fields` is a list of { key, label, type, per, unit, options, remind, reading }. A field that is known keeps its key, so its values stay. */
var kindSave = save(EDIT, async (c, a) => {
	const kind = a.key ? c.kinds.find((one) => one.key === a.key) : null;
	if (a.key && !kind) throw missing("kind of item");
	const [known, taken, fields] = [
		new Set(kind?.fields.map((field) => field.key)),
		/* @__PURE__ */ new Set(),
		[]
	];
	let counted = false;
	for (const row of Array.isArray(a.fields) ? a.fields : []) {
		const label = text$1(row.label, 60);
		if (!label) continue;
		if (!(row.type in TYPES) || !["asset", "visit"].includes(row.per)) throw new UserError(`Choose a type for ${label}.`);
		const options = (Array.isArray(row.options) ? row.options : String(row.options ?? "").split(",")).map((one) => text$1(one, 60)).filter(Boolean).slice(0, 40);
		if (row.type === "choice" && !options.length) throw new UserError(`Write the choices for ${label}, with commas between them.`);
		const base = known.has(row.key) ? row.key : label.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "") || "field";
		let key = base;
		for (let n = 2; taken.has(key); n++) key = `${base}_${n}`;
		taken.add(key);
		const reading = Number(row.type === "number" && row.per === "visit" && Boolean(row.reading) && !counted);
		counted ||= Boolean(reading);
		fields.push({
			key,
			label,
			type: row.type,
			per: row.per,
			unit: text$1(row.unit, 20),
			options: row.type === "choice" ? options : [],
			remind: row.type === "date" && row.per === "asset" ? whole(row.remind, "Days", {
				high: 365,
				blank: 0
			}) : 0,
			reading
		});
	}
	const name = need(a.name, "Name", 60);
	const values = {
		name,
		plural: text$1(a.plural, 60) || `${name}s`,
		brand_label: text$1(a.brand_label, 40) || "Brand",
		model_label: text$1(a.model_label, 40) || "Model",
		serial_label: text$1(a.serial_label, 40) || "Number",
		remind_months: whole(a.remind_months, "Months", {
			high: 120,
			blank: 0
		}),
		remind_reading: whole(a.remind_reading, "Distance or hours", {
			high: 1e7,
			blank: 0
		}),
		fields: JSON.stringify(fields),
		checklist: JSON.stringify((Array.isArray(a.checklist) ? a.checklist : String(a.checklist ?? "").split("\n")).map((one) => text$1(one, 60)).filter(Boolean).slice(0, 40))
	};
	let key = kind?.key ?? "";
	if (kind) await c.db.set("asset_kinds", values, "key=?", [key]);
	else {
		const base = name.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "") || "kind";
		key = base;
		for (let n = 2; c.kinds.some((one) => one.key === key); n++) key = `${base}_${n}`;
		await c.db.run(`INSERT INTO asset_kinds(key,${Object.keys(values).join()},sort,active) VALUES(?,${Object.keys(values).map(() => "?").join()},50,1)`, [key, ...Object.values(values)]);
	}
	await c.log("Saved kind of item", "Settings", name);
	await c.reload();
	return {
		key,
		done: `${name} saved.`
	};
});
/** The text as a customer would get it. */
function sample(c, key) {
	const kind = c.kinds.find((one) => one.active)?.name ?? "Item";
	const item = `${kind} 1234`;
	const job = {
		customer_name: "Ravi Verma",
		job_number: `${c.cfg.job_prefix}-001`,
		estimated_completion: c.today(),
		title: "General service",
		status: key === "msg_ready" ? "Repaired" : key === "msg_done" ? "Closed" : "Pending",
		total: 400
	};
	if (key === "msg_reminder") return fill(c, key, {
		name: job.customer_name,
		item,
		job: job.job_number,
		date: nice(c.today()),
		title: "General service"
	});
	return jobMessage(c, key, job, [{
		name: item,
		kind_name: kind
	}], [{
		item_description: "Labour",
		quantity: 1,
		unit_price: 400
	}]);
}
var messageForm = read(EDIT, async (c) => ({
	messages: MESSAGES.map(([key, name, words, when]) => ({
		key,
		name,
		words,
		when,
		text: c.cfg[key],
		own: c.cfg[key] !== DEFAULTS[key],
		sample: sample(c, key)
	})),
	review_link: c.cfg.review_link,
	remind_ahead: c.cfg.remind_ahead,
	remind_email: c.cfg.remind_email === "1",
	reveal_limit: c.cfg.reveal_limit,
	mail: Boolean(c.cfg.smtp_user)
}));
var MESSAGE_RULES = {
	...Object.fromEntries(MESSAGES.map(([key]) => [key, (value) => text$1(value, 1500) || DEFAULTS[key]])),
	review_link: (value) => text$1(value, 300),
	remind_ahead: (value) => whole(value, "Days", {
		high: 90,
		blank: 7
	}),
	remind_email: (value) => value ? "1" : "0",
	reveal_limit: (value) => whole(value, "Limit", {
		high: 1e4,
		blank: 50
	})
};
var messageSave = save(EDIT, async (c, a) => {
	const next = read1(a, MESSAGE_RULES);
	await c.save(next);
	await c.log("Changed messages", "Settings", Object.keys(next).join(", "));
	return { done: "Saved." };
});
var activity = read(["reports.activity"], async (c, a) => {
	const [wheres, params] = [["1=1"], []];
	for (const [column, value] of [["username", text$1(a.user, 60)], ["module", text$1(a.module, 60)]]) if (value) {
		wheres.push(`${column}=?`);
		params.push(value);
	}
	if (day(a.date)) {
		wheres.push("created_at LIKE ?");
		params.push(`${day(a.date)}%`);
	}
	return {
		...await list$1(c, `SELECT * FROM activity_log WHERE ${wheres.join(" AND ")} ORDER BY created_at DESC, id DESC`, params, a),
		names: (await c.db.all("SELECT DISTINCT username FROM activity_log ORDER BY 1")).map((row) => row.username),
		modules: (await c.db.all("SELECT DISTINCT module FROM activity_log ORDER BY 1")).map((row) => row.module)
	};
});
// src/calls/shared.ts
var shared_exports = /* @__PURE__ */ __exportAll({
	firstCheck: () => firstCheck,
	firstJoin: () => firstJoin,
	shared: () => shared,
	sharedCheck: () => sharedCheck,
	sharedCode: () => sharedCode,
	sharedDevices: () => sharedDevices,
	sharedJoin: () => sharedJoin,
	sharedLogin: () => sharedLogin,
	sharedNow: () => sharedNow,
	sharedOff: () => sharedOff,
	sharedRemove: () => sharedRemove,
	sharedStart: () => sharedStart
});
var saved = async () => {
	const kept = await outside.secrets.get("database").catch(() => null);
	return kept ? JSON.parse(kept) : null;
};
/** The login as typed, or as the code of another device. Without a password the saved one is used, if it is for the same server and user. */
async function typed(a) {
	const code = readJoinCode(String(a.code ?? ""));
	if (code) return code.login;
	if (a.code) throw new UserError("That is not a join code. Copy or scan it again.");
	const login = cleanLogin(a);
	if (!login.password) {
		const old = await saved();
		if (old && [
			"kind",
			"host",
			"port",
			"user"
		].every((key) => old[key] === login[key])) login.password = old.password;
	}
	return login;
}
/** The web version has its login from the settings of the server. Disconnected from here, nobody could sign in any more to connect it again. */
var notHosted = () => {
	if (outside.kind === "server") throw new UserError("The web version gets its database from the settings on the server. Change it there.");
};
var nameOf = (a) => text$1(a.name, 60) || outside.device.slice(0, 60) || "Device";
var noteAll = (c, action, detail = "shared database") => c.db.hold(() => c.log(action, "Settings", detail));
var shared = read(["admin"], async (c) => {
	const [now, login] = [await syncStatus(c.db), await saved()];
	return {
		now,
		login: login && {
			kind: login.kind,
			host: login.host,
			port: login.port,
			database: login.database,
			user: login.user,
			tls: login.tls,
			ca: login.ca
		},
		kinds: KINDS$1,
		tls: TLS,
		device: outside.device,
		short: now ? await c.db.all("SELECT id,item_name,godown_qty,office_qty FROM products WHERE godown_qty<0 OR office_qty<0 ORDER BY item_name LIMIT 50") : [],
		notes: await c.db.all("SELECT * FROM activity_log WHERE module='Sync' ORDER BY created_at DESC, id DESC LIMIT 20")
	};
});
/** Asked for after the page, because the server may be far away. */
var sharedDevices = slow(["admin"], async (c) => {
	const now = await c.db.hold(() => syncStatus(c.db));
	if (!now) return [];
	return (await outside.engine.devices(now.num)).filter((row) => !row.removed).map((row) => {
		const seconds = (Date.now() - Date.parse(`${row.last_seen.replace(" ", "T")}Z`)) / 1e3;
		return {
			num: row.num,
			name: row.name,
			me: row.num === now.num,
			seen: row.last_seen,
			online: seconds < 150
		};
	});
});
var look = async (a) => {
	const found = await outside.engine.look(await typed(a));
	return { found: found && {
		company: found.company,
		records: found.records,
		devices: found.devices.filter((row) => !row.removed).map((row) => row.name)
	} };
};
var sharedCheck = slow(["admin"], (_, a) => look(a));
var sharedStart = slow(["admin"], async (c, a) => {
	notHosted();
	const replace = a.how === "replace";
	if (replace && text$1(a.confirm).toUpperCase() !== "REPLACE") throw new UserError("Type REPLACE to confirm. The shared data is then deleted and replaced by what is on this device.");
	const login = await typed(a);
	await outside.engine.begin(login, nameOf(a), replace);
	await noteAll(c, replace ? "Replaced the shared database" : "Started syncing", login.host);
	c.db.changed();
	return { done: "This device now shares its data. Connect the others next." };
});
var sharedJoin = slow(["admin"], async (c, a) => {
	notHosted();
	if (text$1(a.confirm).toUpperCase() !== "REPLACE") throw new UserError("Type REPLACE to confirm. What is on this device is then replaced by the shared data. A copy is kept.");
	await outside.engine.join(await typed(a), nameOf(a), () => c.db.hold(() => makeBackup(c, "before-join")));
	c.db.changed();
	return { done: "This device now has the shared data. Sign in with an account from there." };
});
/** The login of the database for the next device, together with an invitation when it is for a colleague. Whoever has this code can read everything, so it asks for the password. */
var sharedCode = slow(["admin"], async (c, a) => {
	if (outside.kind === "server") throw new UserError("The join code holds the password of the database, so the web version on the server does not show it. Open this page in the app on a computer.");
	if (!await checkPassword(c.user.password_hash, String(a.mine ?? ""))) throw new UserError("Your password is not correct.");
	const login = await saved();
	if (!login || !await c.db.hold(() => syncStatus(c.db))) throw new UserError("Connect this device first.");
	if (isLocal(login.host)) throw new UserError("The database is saved here as “localhost”, which other devices cannot reach. Change the login to the address of that computer first.");
	let invite = "";
	if (a.user) {
		invite = (await c.db.hold(() => c.db.tx(() => userInvite.run(c, { id: a.user })))).token;
		await outside.engine.cycle();
	}
	await noteAll(c, "Showed the join code");
	return { code: joinCode(login, invite) };
});
var sharedLogin = slow(["admin"], async (c, a) => {
	notHosted();
	await outside.engine.newLogin(await typed(a));
	await noteAll(c, "Changed the database login");
	return { done: "The new login works and is saved." };
});
var sharedNow = slow(["admin"], async () => {
	await outside.engine.cycle();
	return { done: "Everything is up to date." };
});
var sharedOff = slow(["admin"], async (c) => {
	notHosted();
	await outside.engine.end();
	await noteAll(c, "Stopped syncing");
	c.db.changed();
	return { done: "This device keeps its data and works on its own now." };
});
var sharedRemove = slow(["admin"], async (c, a) => {
	const num = Number(a.num);
	const own = (await c.db.hold(() => syncStatus(c.db)))?.num;
	if (!Number.isInteger(num) || num === own) throw new UserError("Use Disconnect to remove this device.");
	await outside.engine.remove(num, own);
	await noteAll(c, "Removed a device from the shared database", text$1(a.name, 60));
	return { done: "That device can no longer sync. It still has the data it already received." };
});
async function mustBeNew(c) {
	if (c.via !== "here" || await c.db.hold(() => c.db.one("SELECT 1 FROM users LIMIT 1"))) throw new UserError("This device is already set up. Sign in instead.");
}
var firstCheck = open(slow([], async (c, a) => {
	await mustBeNew(c);
	return look(a);
}));
var firstJoin = open(slow([], async (c, a) => {
	await mustBeNew(c);
	await outside.engine.join(await typed(a), nameOf(a));
	c.db.changed();
	return {
		invite: readJoinCode(String(a.code ?? ""))?.invite ?? "",
		done: "This device is connected. Sign in with your usual account."
	};
}));
// src/calls/stock.ts
var stock_exports = /* @__PURE__ */ __exportAll({
	categoryDelete: () => categoryDelete,
	categoryLimit: () => categoryLimit,
	categoryList: () => categoryList,
	categoryRename: () => categoryRename,
	findProducts: () => findProducts,
	importInfo: () => importInfo,
	importLook: () => importLook,
	importSave: () => importSave,
	productDelete: () => productDelete,
	productForm: () => productForm,
	productSave: () => productSave,
	products: () => products,
	stockClear: () => stockClear
});
var STOCK = {
	low: "quantity>0 AND quantity<=low_stock_threshold",
	out: "quantity<=0"
};
var categories = async (c) => (await c.db.all("SELECT DISTINCT category FROM products ORDER BY category COLLATE NOCASE")).map((row) => row.category);
var limitFor = async (c, category) => await c.db.value("SELECT threshold FROM category_thresholds WHERE category=?", [category]) ?? Number(c.cfg.default_low_stock);
var products = read(["inventory.view"], async (c, a) => {
	const [q, category] = [text$1(a.q, 200), text$1(a.category, 100)];
	const [wheres, params] = [["1=1"], []];
	if (q) {
		wheres.push("(item_name LIKE ? ESCAPE '\\' OR sub_category LIKE ? ESCAPE '\\' OR category LIKE ? ESCAPE '\\')");
		params.push(like(q), like(q), like(q));
	}
	if (category) {
		wheres.push("category=?");
		params.push(category);
	}
	const base = wheres.join(" AND ");
	const stock = a.stock in STOCK ? a.stock : "";
	const page = await list$1(c, `SELECT * FROM products WHERE ${base}${stock && ` AND ${STOCK[stock]}`} ORDER BY ${stock ? "quantity, category, item_name" : "category COLLATE NOCASE, sub_category COLLATE NOCASE, item_name COLLATE NOCASE"}`, params, a);
	const counts = {};
	for (const key of Object.keys(STOCK)) counts[key] = await c.db.value(`SELECT COUNT(*) FROM products WHERE ${base} AND ${STOCK[key]}`, params);
	let message = "";
	if (stock) {
		const lines = [`*${c.cfg.company}* – low stock, ${nice(c.today())}`];
		let last = "";
		for (const row of await c.db.all(`SELECT * FROM products WHERE ${base} AND quantity<=low_stock_threshold ORDER BY category,item_name`, params)) {
			if (row.category !== last) {
				last = row.category;
				lines.push("", `*${last}*`);
			}
			lines.push(`• ${row.item_name}: ${row.quantity} left`);
		}
		message = lines.join("\n");
	}
	return {
		...page,
		counts,
		categories: await categories(c),
		text: message
	};
});
var productForm = read(["inventory.edit"], async (c, a) => {
	const product = a.id ? await c.db.one("SELECT * FROM products WHERE id=?", [id(a.id)]) : null;
	if (a.id && !product) throw missing("product");
	return {
		product,
		categories: await categories(c),
		subs: (await c.db.all("SELECT DISTINCT sub_category FROM products WHERE sub_category<>'' ORDER BY 1")).map((row) => row.sub_category),
		limit: Number(c.cfg.default_low_stock)
	};
});
var productSave = save(["inventory.edit"], async (c, a) => {
	const [pid, name, category] = [
		id(a.id),
		need(a.item_name, "Item name", 200),
		need(a.category, "Category", 100)
	];
	const [godown, office] = [whole(a.godown_qty, "Godown quantity", { blank: 0 }), whole(a.office_qty, "Office quantity", { blank: 0 })];
	const old = pid ? await c.db.one("SELECT * FROM products WHERE id=?", [pid]) : null;
	if (pid && !old) throw missing("product");
	const values = {
		category,
		sub_category: text$1(a.sub_category, 100),
		item_name: name,
		godown_qty: godown,
		office_qty: office,
		quantity: godown + office,
		low_stock_threshold: whole(a.low_stock_threshold, "Low-stock limit", { blank: await limitFor(c, category) }),
		updated_at: c.now()
	};
	if (await c.db.one("SELECT 1 FROM products WHERE item_name=? COLLATE NOCASE AND category=? COLLATE NOCASE AND id<>?", [
		name,
		category,
		pid
	])) throw new UserError(`${name} is already in ${category}. Edit that product instead.`);
	if (old) {
		if (!await c.db.set("products", {
			...values,
			version: old.version + 1
		}, "id=? AND version=?", [pid, Number(a.version) || 0])) throw new UserError("The stock of this product changed while you were editing. Open it again to see the new count.");
	} else await c.db.add("products", {
		...values,
		created_at: c.now()
	});
	await c.log(old ? "Edited product" : "Added product", "Inventory", `${name} · Godown ${godown}, Office ${office}${old ? ` (was ${old.godown_qty}/${old.office_qty})` : ""}`);
	return { done: `${name} saved.` };
});
var productDelete = save(["inventory.delete"], async (c, a) => {
	const row = await c.db.one("SELECT * FROM products WHERE id=?", [id(a.id)]);
	if (!row) throw missing("product");
	if (row.quantity > 0) throw new UserError(`${row.item_name} still has ${row.quantity} in stock. Set the stock to 0 first.`);
	await c.db.run("DELETE FROM products WHERE id=?", [row.id]);
	await c.log("Deleted product", "Inventory", row.item_name);
	return { done: `${row.item_name} deleted.` };
});
var categoryList = read(["inventory.categories"], async (c) => ({
	rows: await c.db.all("SELECT p.category, COUNT(*) AS products, SUM(p.quantity) AS stock, t.threshold FROM products p LEFT JOIN category_thresholds t ON t.category=p.category GROUP BY p.category ORDER BY p.category COLLATE NOCASE"),
	subs: await c.db.all("SELECT category,sub_category,COUNT(*) AS n FROM products WHERE sub_category<>'' GROUP BY 1,2 ORDER BY 2"),
	limit: Number(c.cfg.default_low_stock)
}));
/** Renames a category or subcategory. Using an existing name merges the two. */
var categoryRename = save(["inventory.categories"], async (c, a) => {
	const [old, name, parent] = [
		need(a.old, "Category"),
		need(a.name, "New name", 100),
		text$1(a.parent)
	];
	let count;
	if (parent) count = await c.db.set("products", { sub_category: name }, "category=? AND sub_category=?", [parent, old]);
	else {
		if (old !== name && !a.merge && await c.db.one("SELECT 1 FROM products WHERE category=?", [name])) throw new UserError(`${name} already exists. Choose “Merge” to combine them.`);
		count = await c.db.set("products", { category: name }, "category=?", [old]);
		if (old !== name) {
			await c.db.run("UPDATE OR IGNORE category_thresholds SET category=? WHERE category=?", [name, old]);
			await c.db.run("DELETE FROM category_thresholds WHERE category=?", [old]);
		}
	}
	await c.log("Renamed category", "Inventory", `${old} → ${name} (${count} products)`);
	return { done: `${count} product(s) moved to ${name}.` };
});
var categoryLimit = save(["inventory.categories"], async (c, a) => {
	const [category, limit] = [text$1(a.category), whole(a.limit, "Limit")];
	if (category) await c.db.run("INSERT INTO category_thresholds VALUES(?,?) ON CONFLICT(category) DO UPDATE SET threshold=excluded.threshold", [category, limit]);
	else await c.save({ default_low_stock: String(limit) });
	if (a.apply) await c.db.run(`UPDATE products SET low_stock_threshold=?${category ? " WHERE category=?" : ""}`, category ? [limit, category] : [limit]);
	await c.log("Low-stock limit", "Inventory", `${category || "Default"}: ${limit}`);
	return { done: "Low-stock limit saved." };
});
var categoryDelete = save(["inventory.delete"], async (c, a) => {
	const category = need(a.category, "Category");
	const left = await c.db.value("SELECT COALESCE(SUM(quantity),0) FROM products WHERE category=?", [category]);
	if (left) throw new UserError(`${category} still has ${left} items in stock.`);
	const { changes } = await c.db.run("DELETE FROM products WHERE category=?", [category]);
	await c.db.run("DELETE FROM category_thresholds WHERE category=?", [category]);
	await c.log("Deleted category", "Inventory", `${category} (${changes} products)`);
	return { done: `${category} deleted.` };
});
var COLUMNS = {
	category: ["category"],
	sub: [
		"sub category",
		"subcategory",
		"sub_category"
	],
	item: [
		"item name",
		"item",
		"product",
		"product name",
		"item_name"
	],
	godown: [
		"godown qty",
		"godown",
		"godown quantity",
		"warehouse",
		"quantity",
		"qty",
		"total qty",
		"stock"
	],
	office: [
		"office qty",
		"office",
		"office quantity",
		"counter"
	],
	limit: [
		"low stock threshold",
		"threshold",
		"low stock",
		"limit"
	]
};
/** The rows of a file, as [category, sub, item, godown, office, limit]. The page has already opened the file. */
function readTable(table) {
	const rows = (Array.isArray(table) ? table : []).filter((row) => Array.isArray(row) && row.some((cell) => text$1(cell)));
	if (!rows.length) throw new UserError("That file is empty.");
	const head = rows[0].map((cell) => text$1(cell).toLowerCase());
	const where = Object.fromEntries(Object.entries(COLUMNS).map(([key, names]) => [key, names.map((name) => head.indexOf(name)).find((at) => at >= 0) ?? -1]));
	if (where.category < 0 || where.item < 0) throw new UserError("The first row needs the headings Category and Item Name.");
	const out = [];
	for (const [at, line] of rows.slice(1, 5001).entries()) {
		const cell = (key) => where[key] >= 0 ? text$1(line[where[key]], 200) : "";
		if (!cell("category") || !cell("item")) continue;
		try {
			out.push({
				category: cell("category").slice(0, 100),
				sub: cell("sub").slice(0, 100),
				item: cell("item"),
				godown: whole(cell("godown"), "", { blank: 0 }),
				office: whole(cell("office"), "", { blank: 0 }),
				limit: cell("limit") ? whole(cell("limit")) : null
			});
		} catch {
			throw new UserError(`Row ${at + 2} (${cell("item")}): quantities must be whole numbers.`);
		}
	}
	if (!out.length) throw new UserError("No rows with both a category and an item name were found.");
	return out;
}
var importLook = read(["inventory.import"], async (c, a) => {
	const have = new Map((await c.db.all("SELECT * FROM products")).map((row) => [`${row.category}\n${row.item_name}`.toLowerCase(), row]));
	return readTable(a.table).map((row) => ({
		...row,
		now: have.get(`${row.category}\n${row.item}`.toLowerCase())?.quantity ?? null
	}));
});
var importInfo = read(["inventory.import"], async (c) => ({
	count: await c.db.value("SELECT COUNT(*) FROM products"),
	logs: await c.db.all("SELECT * FROM inventory_import_log ORDER BY created_at DESC, id DESC LIMIT 60"),
	admin: c.admin
}));
/** how: 'set' replaces the stock of known products, 'add' adds to it. */
var importSave = save(["inventory.import"], async (c, a) => {
	let [added, changed] = [0, 0];
	for (const row of readTable(a.table)) {
		const old = await c.db.one("SELECT * FROM products WHERE item_name=? COLLATE NOCASE AND category=? COLLATE NOCASE", [row.item, row.category]);
		const [godown, office] = [row.godown + (old && a.how !== "set" ? old.godown_qty : 0), row.office + (old && a.how !== "set" ? old.office_qty : 0)];
		if (old) {
			await c.db.set("products", {
				godown_qty: godown,
				office_qty: office,
				quantity: godown + office,
				sub_category: row.sub || old.sub_category,
				low_stock_threshold: row.limit ?? old.low_stock_threshold,
				updated_at: c.now(),
				version: old.version + 1
			}, "id=?", [old.id]);
			changed++;
		} else {
			await c.db.add("products", {
				category: row.category,
				sub_category: row.sub,
				item_name: row.item,
				godown_qty: godown,
				office_qty: office,
				quantity: godown + office,
				low_stock_threshold: row.limit ?? await limitFor(c, row.category),
				created_at: c.now(),
				updated_at: c.now()
			});
			added++;
		}
		await c.db.add("inventory_import_log", {
			action: old ? "updated" : "new",
			category: row.category,
			sub_category: row.sub,
			item_name: row.item,
			qty_before: old?.quantity ?? 0,
			qty_after: godown + office,
			imported_by: c.user.username,
			created_at: c.now()
		});
	}
	await c.log("Imported stock", "Inventory", `${added} new, ${changed} ${a.how === "set" ? "replaced" : "added to"}`);
	return { done: `Import finished: ${added} new products, ${changed} updated.` };
});
/** Starts the stock list again, for example before the first full import. Sales, jobs and challans keep their lines. */
var stockClear = save([], async (c, a) => {
	if (!c.admin) throw new UserError("Only an administrator can do this.", "denied");
	if (text$1(a.confirm).toUpperCase() !== "CLEAR") throw new UserError("Type CLEAR to confirm.");
	const copy = await makeBackup(c, "before-clear");
	const { changes } = await c.db.run("DELETE FROM products");
	await c.db.run("DELETE FROM inventory_import_log");
	await c.log("Cleared the stock list", "Inventory", `${changes} products. Backup: ${copy}`);
	return { done: `${changes} products removed. The data from before is saved as ${copy}.` };
});
var findProducts = read([
	"inventory.view",
	"sales.create",
	"challan.edit",
	"cashbook.create"
], async (c, a) => {
	const q = text$1(a.q, 100);
	return (await c.db.all("SELECT * FROM products WHERE quantity>0 AND (item_name LIKE ? ESCAPE '\\' OR sub_category LIKE ? ESCAPE '\\') ORDER BY item_name LIKE ? ESCAPE '\\' DESC, item_name LIMIT 15", [
		like(q),
		like(q),
		like(q).slice(1)
	])).map((row) => ({
		label: row.item_name,
		note: `${row.category} · Godown ${row.godown_qty}, Office ${row.office_qty}`,
		id: row.id,
		name: row.item_name,
		place: row.godown_qty > 0 ? "godown" : "office"
	}));
});
// src/calls/index.ts
var parts = {
	...account_exports,
	...backup_exports,
	...closing_exports,
	...contacts_exports,
	...home_exports,
	...live_exports,
	...people_exports,
	...parts_exports,
	...places_exports,
	...reminders_exports,
	...reports_exports,
	...service_exports,
	...settings_exports,
	...shared_exports,
	...stock_exports,
	...team_exports,
	...trade_exports
};
var isCall = (value) => typeof value === "object" && value !== null && "run" in value && "any" in value && "kind" in value;
var CALLS = new Map(Object.entries(parts).filter((entry) => isCall(entry[1])));
var Desk = class {
	db;
	/** Something was saved here. */
	onSaved = () => void 0;
	shown = /* @__PURE__ */ new Map();
	constructor(db) {
		this.db = db;
	}
	/** The person behind a token. Inside hold(). */
	async who(c, call, { token }) {
		c.signin = token ? digest(token) : "";
		const row = c.signin && await c.db.one("SELECT u.*, s.last_seen AS seen, s.device AS sign_device, s.ip AS sign_ip FROM signins s JOIN users u ON u.id=s.user_id WHERE s.token=? AND u.active=1", [c.signin]);
		if (!row) {
			if (call.way === "open") return;
			throw new UserError("You are signed out. Sign in again.", "signin");
		}
		const { seen, sign_device, sign_ip, ...user } = row;
		await c.be(user);
		c.device ||= sign_device;
		let mine = this.shown.get(c.signin);
		if (!mine) this.shown.set(c.signin, mine = /* @__PURE__ */ new Map());
		c.shown = mine;
		if (!seen || seen < c.now().slice(0, 16) || c.ip && c.ip !== sign_ip) await c.db.run("UPDATE signins SET last_seen=?, ip=? WHERE token=?", [
			c.now(),
			c.ip || sign_ip,
			c.signin
		]);
		if (user.must_change && !call.way) throw new UserError("Choose your own password first.", "password");
	}
	async ready(call, asker, args) {
		const c = await Ctx.open(this.db);
		Object.assign(c, {
			via: asker.via,
			ip: asker.ip,
			device: asker.device.slice(0, 80)
		});
		if (asker.via !== "here" && c.cfg.sharing !== "1") throw new UserError("Live access is off. Turn it on at the device that keeps the data, under Settings, Live access.", "closed");
		await this.who(c, call, asker);
		if (c.places.some((one) => one.id === args._at) && mayAt(c, args._at)) c.at = args._at;
		if (call.any.length && !(call.any.includes("admin") && c.admin) && !call.any.some((perm) => c.can(perm))) throw denied();
		return c;
	}
	/** Whether this token belongs to someone who is signed in. */
	async knows(token) {
		return Boolean(token && await this.db.hold(() => this.db.one("SELECT 1 FROM signins s JOIN users u ON u.id=s.user_id WHERE s.token=? AND u.active=1", [digest(token)])));
	}
	async call(name, args, asker) {
		const call = CALLS.get(name);
		if (!call) throw new UserError("This app is older or newer than the one with the data. Update both.", "version");
		if (call.kind === "read") return this.db.hold(async () => call.run(await this.ready(call, asker, args), args));
		if (call.kind === "slow") return call.run(await this.db.hold(() => this.ready(call, asker, args)), args).finally(() => this.onSaved());
		const result = await this.db.hold(async () => {
			const c = await this.ready(call, asker, args);
			return this.db.tx(() => call.run(c, args));
		});
		this.db.changed();
		this.onSaved();
		return result;
	}
};
/** What to tell the person about something that went wrong. Details of other errors stay on this device. */
function tell(error) {
	if (error instanceof UserError) return {
		error: error.message,
		code: error.code
	};
	console.error(error);
	return {
		error: "Something went wrong, and nothing was saved. Try again.",
		code: "crash"
	};
}
// src/live/host.ts
/** A request whose answer got lost is sent again with the same mark. So long it is known, and not done twice. */
var KNOWN_FOR = 6e5;
var NO_TUNNEL = {
	kind: "",
	address: "",
	error: "",
	part: 0,
	starting: false
};
var Hosting = class {
	desk;
	door;
	done = /* @__PURE__ */ new Map();
	now = {
		on: false,
		port: 0,
		addresses: [],
		print: "",
		error: "",
		options: {
			awake: true,
			startup: false
		},
		tunnel: NO_TUNNEL
	};
	wanted = {
		kind: "",
		address: ""
	};
	line = Promise.resolve();
	again;
	tries = 0;
	/** Requests that wait for news. */
	waiting = 0;
	constructor(desk, door) {
		this.desk = desk;
		this.door = door;
		door.listen({
			ask: (asked) => this.answer(asked),
			moved: (addresses) => this.set({ addresses }),
			progress: (part) => this.set({ tunnel: {
				...this.now.tunnel,
				part
			} }),
			ended: () => {
				this.set({ tunnel: {
					...this.now.tunnel,
					address: "",
					error: "The connection to the internet service ended. It is starting again."
				} });
				this.later();
			}
		});
	}
	set(part) {
		this.now = {
			...this.now,
			...part
		};
		this.desk.db.changed();
	}
	state() {
		return this.now;
	}
	async answer({ path, token, body, via, ip, device }) {
		const who = {
			token,
			via,
			ip,
			device
		};
		const reply = (value) => ({
			status: 200,
			body: JSON.stringify({
				ease: 1,
				value
			})
		});
		try {
			if (path === "/api/hello") return reply((await this.desk.call("hello", {}, who)).id);
			if (path === "/api/known") return {
				status: await this.desk.knows(token) ? 200 : 401,
				body: "{}"
			};
			const asked = JSON.parse(body);
			if (path === "/api/wait") {
				if (!await this.desk.knows(token)) return {
					status: 200,
					body: JSON.stringify({
						ease: 1,
						error: "You are signed out. Sign in again.",
						code: "signin"
					})
				};
				return {
					status: 200,
					body: JSON.stringify({
						ease: 1,
						value: await this.news(Number(asked.since), Math.min(50, Number(asked.seconds) || 0)),
						addresses: this.everywhere()
					})
				};
			}
			if (path !== "/api/call") return {
				status: 404,
				body: "{}"
			};
			const name = String(asked.name);
			const work = async () => {
				try {
					return reply(await this.desk.call(name, asked.args ?? {}, who) ?? null);
				} catch (error) {
					return {
						status: 200,
						body: JSON.stringify({
							ease: 1,
							...tell(error)
						})
					};
				}
			};
			if (!asked.once || CALLS.get(name)?.kind === "read") return await work();
			for (const [key, { at }] of this.done) if (Date.now() - at > KNOWN_FOR || this.done.size > 1e3) this.done.delete(key);
			else break;
			const mark = `${token}\n${name}\n${asked.once}`;
			let found = this.done.get(mark);
			if (!found) this.done.set(mark, found = {
				at: Date.now(),
				told: work()
			});
			return await found.told;
		} catch (error) {
			return {
				status: 200,
				body: JSON.stringify({
					ease: 1,
					...tell(error)
				})
			};
		}
	}
	everywhere() {
		return [...this.now.addresses, ...this.now.tunnel.address ? [this.now.tunnel.address] : []];
	}
	/** Comes back when something changed, or after a while without. */
	news(since, seconds) {
		const { db } = this.desk;
		if (db.version !== since || !seconds || this.waiting >= 300) return Promise.resolve(db.version);
		this.waiting++;
		return new Promise((resolve) => {
			const end = () => {
				clearTimeout(timer);
				stop();
				this.waiting--;
				resolve(db.version);
			};
			const timer = setTimeout(end, seconds * 1e3);
			const stop = db.subscribe(end);
		});
	}
	kept(key) {
		return this.desk.db.hold(() => this.desk.db.value("SELECT value FROM device WHERE key=?", [key]));
	}
	keep(key, value) {
		return this.desk.db.hold(() => this.desk.db.run("INSERT INTO device VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [key, value]));
	}
	async choose(options) {
		await this.keep("awake", options.awake ? "1" : "0");
		await this.keep("startup", options.startup ? "1" : "0");
		this.set({ options });
		await this.door.stay({
			on: this.now.on,
			...options
		});
	}
	follow(on, tunnel) {
		const mine = this.line.then(async () => {
			if (on && !this.now.on) try {
				const { port, addresses, print } = await this.door.start(Number(await this.kept("live_port")) || 0);
				await this.keep("live_port", String(port));
				this.set({
					on: true,
					port,
					addresses,
					print,
					error: ""
				});
			} catch (error) {
				this.set({
					on: false,
					error: error.message
				});
			}
			else if (!on && (this.now.on || this.now.error)) {
				clearTimeout(this.again);
				await this.door.stop();
				this.set({
					on: false,
					addresses: [],
					error: "",
					tunnel: NO_TUNNEL
				});
			}
			const options = {
				awake: await this.kept("awake") !== "0",
				startup: await this.kept("startup") === "1"
			};
			this.now = {
				...this.now,
				options
			};
			await this.door.stay({
				on: this.now.on,
				...options
			});
			const next = this.now.on ? tunnel : {
				kind: "",
				address: ""
			};
			if (next.kind !== this.wanted.kind || next.address !== this.wanted.address || next.kind && !this.now.tunnel.address && !this.now.tunnel.starting) {
				clearTimeout(this.again);
				this.tries = 0;
				this.wanted = next;
				this.dig();
			}
		});
		this.line = mine.catch(() => void 0);
		return mine;
	}
	async dig() {
		const wish = this.wanted;
		if (!wish.kind) {
			await this.door.closeTunnel?.();
			this.set({ tunnel: NO_TUNNEL });
			return;
		}
		this.set({ tunnel: {
			kind: wish.kind,
			address: "",
			error: "",
			part: 0,
			starting: true
		} });
		try {
			if (!this.door.openTunnel) throw new Error("This device cannot start that service. Use a computer for it, or a shared database.");
			const address = await this.door.openTunnel(wish.kind, wish.address);
			if (wish !== this.wanted) return;
			this.tries = 0;
			this.set({ tunnel: {
				kind: wish.kind,
				address,
				error: "",
				part: 1,
				starting: false
			} });
		} catch (error) {
			if (wish !== this.wanted) return;
			this.set({ tunnel: {
				kind: wish.kind,
				address: "",
				error: error.message,
				part: 0,
				starting: false
			} });
			this.later();
		}
	}
	/** After the internet was away for a moment, the way in comes back by itself. */
	later() {
		clearTimeout(this.again);
		if (!this.wanted.kind || !this.door.openTunnel) return;
		this.again = setTimeout(() => {
			if (this.wanted.kind && !this.now.tunnel.address && !this.now.tunnel.starting) this.dig();
		}, Math.min(600, 15 * 2 ** this.tries++) * 1e3);
		this.again.unref?.();
	}
	async check() {
		return await this.door.check?.() ?? {
			rows: [],
			fix: false
		};
	}
	async fix() {
		await this.door.fix?.();
	}
};
// server/setup-page.ts
var setupHeaders = {
	"Cache-Control": "no-store",
	"Content-Type": "text/html; charset=utf-8",
	"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
	"X-Content-Type-Options": "nosniff",
	"X-Frame-Options": "DENY",
	"Referrer-Policy": "no-referrer"
};
var escape = (text) => text.replace(/[&<>"']/g, (char) => ({
	"&": "&amp;",
	"<": "&lt;",
	">": "&gt;",
	"\"": "&quot;",
	"'": "&#39;"
})[char]);
function render(token, error = "") {
	return `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connect your database · Ease Service</title>
<style>
  *{box-sizing:border-box}body{margin:0;background:#131925;color:#edf0f6;font:16px/1.5 system-ui,sans-serif;color-scheme:dark}
  main{max-width:38rem;margin:clamp(1rem,7vh,5rem) auto;padding:0 1rem}
  section{background:#202631;border:1px solid #414853;border-radius:1.25rem;padding:clamp(1rem,5vw,2rem)}
  h1{margin:0 0 .5rem;font-size:clamp(1.6rem,6vw,2.1rem);line-height:1.2}
  p{margin:0 0 1rem;color:#b9c2d2}
  label{display:block;margin:.9rem 0 .3rem;font-weight:650}
  input,select,textarea,button{font:inherit;border:1px solid #576174;border-radius:.65rem;padding:.65rem .75rem;color:inherit}
  input,select,textarea{width:100%;background:#151b25}
  button{margin-top:1rem;background:#5a46be;border-color:#8f7be5;font-weight:700;cursor:pointer}
  code{overflow-wrap:anywhere}summary{cursor:pointer}details{margin-top:1rem}
  .error{padding:.7rem .9rem;border-radius:.65rem;background:#442b32;color:#ffdce1}
</style>
<main><section>
  <h1>Connect your database</h1>
  <p>Paste a join code from Ease Service’s Shared database settings or a connection string.</p>
  ${error ? `<p class="error" role="alert">${escape(error)}</p>` : ""}
  <form method="post" action="/setup">
    <input type="hidden" name="csrf" value="${token}">
    <label for="database">Join code or connection string</label>
    <input id="database" name="address" type="password" maxlength="16384" autocomplete="off" required>
    <p>PostgreSQL <code>postgresql://user:password@host:5432/database</code><br>
       MySQL <code>mysql://user:password@host:3306/database</code></p>
    <label for="tls">Database TLS</label>
    <select id="tls" name="tls">
      <option value="">Automatic</option>
      <option value="verify">Verify server certificate</option>
      <option value="encrypt">Encryption only (no CA needed)</option>
      <option value="off">Off (database on this server only)</option>
    </select>
    <details><summary>CA certificate (optional)</summary>
      <label for="ca">CA certificate</label>
      <textarea id="ca" name="ca" maxlength="32768" rows="5" placeholder="Paste the PEM from your database provider"></textarea>
    </details>
    <button type="submit">Connect database</button>
  </form>
</section></main></html>`;
}
/** This form has no dependency on the main web app or on its browser cache. */
function databaseSetupPage(configure) {
	const token = randomBytes(24).toString("base64url");
	const redirect = (response, location) => {
		response.writeHead(303, {
			...setupHeaders,
			Location: location
		});
		response.end();
	};
	const page = (request, response, status, error = "") => {
		response.writeHead(status, setupHeaders);
		response.end(request.method === "HEAD" ? void 0 : render(token, error));
	};
	async function submit(request, response, connect) {
		if (!/^application\/x-www-form-urlencoded(?:\s*;|$)/i.test(request.headers["content-type"] ?? "")) {
			request.resume();
			return page(request, response, 415, "Open the setup form and try again.");
		}
		const chunks = [];
		let size = 0;
		for await (const bytes of request.iterator({ destroyOnReturn: false })) {
			size += bytes.length;
			if (size > 163840) {
				request.resume();
				return page(request, response, 413, "The connection details are too long.");
			}
			chunks.push(bytes);
		}
		const form = new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
		if (form.get("csrf") !== token) return page(request, response, 403, "Reload setup and try again.");
		try {
			await connect({
				address: form.get("address"),
				tls: form.get("tls"),
				ca: form.get("ca")
			});
			redirect(response, "/");
		} catch (error) {
			page(request, response, 400, error instanceof Error ? error.message : "Could not connect. Try again.");
		}
	}
	return (request, response) => {
		const pathname = request.url?.split("?", 1)[0];
		const reads = request.method === "GET" || request.method === "HEAD";
		const connect = configure();
		if (connect && reads && (pathname === "/" || pathname === "/join" || pathname === "/join/")) {
			redirect(response, "/setup");
			return true;
		}
		if (pathname !== "/setup" && pathname !== "/setup/") return false;
		if (!connect) {
			request.resume();
			redirect(response, "/");
		} else if (reads) page(request, response, 200);
		else if (request.method === "POST") submit(request, response, connect).catch(() => {
			if (!response.headersSent) page(request, response, 400, "Could not read the setup form. Try again.");
			else response.destroy();
		});
		else {
			request.resume();
			response.writeHead(405, {
				...setupHeaders,
				Allow: "GET, HEAD, POST"
			});
			response.end();
		}
		return true;
	};
}
// server/web-sessions.ts
var KEEP = 7776e6;
var mark = (key) => `INSERT INTO web_session_changes(token, stamp) VALUES(${key}, 1)
  ON CONFLICT(token) DO UPDATE SET stamp=stamp+1;`;
/** Keeps the hosted sign-in records outside the service's disposable SQLite copy. */
function hostedSessions(db, connect, login, site) {
	let line = Promise.resolve();
	async function remote(work) {
		const store = await new Remote(connect, login).open();
		try {
			return await work(store);
		} finally {
			await store.close();
		}
	}
	async function sendChanges() {
		for (;;) {
			const rows = await db.hold(() => db.all(`SELECT q.token, q.stamp, s.user_id, s.device, s.ip, s.created_at, s.last_seen,
        u.password_hash, u.active FROM web_session_changes q LEFT JOIN signins s ON s.token=q.token
        LEFT JOIN users u ON u.id=s.user_id ORDER BY q.token LIMIT 100`));
			if (!rows.length) return;
			const now = Date.now();
			const changes = rows.map((row) => {
				const expires = Date.parse(String(row.created_at ?? "").replace(" ", "T") + "Z") + KEEP;
				const session = row.active && expires > now ? {
					token: row.token,
					user_id: row.user_id,
					fingerprint: digest(row.password_hash),
					device: row.device ?? "",
					ip: row.ip ?? "",
					created_at: row.created_at,
					last_seen: row.last_seen ?? row.created_at,
					expires
				} : null;
				return {
					token: String(row.token),
					session
				};
			});
			await remote((store) => store.saveWebSessions(site, changes));
			await db.hold(() => db.tx(async () => {
				for (const row of rows) await db.run("DELETE FROM web_session_changes WHERE token=? AND stamp=?", [row.token, row.stamp]);
			}));
		}
	}
	async function restore() {
		await db.hold(() => db.tx(async () => {
			const exists = await db.one("SELECT name FROM sqlite_master WHERE type='table' AND name='web_session_changes'");
			await db.run("CREATE TABLE IF NOT EXISTS web_session_changes (token TEXT PRIMARY KEY, stamp INTEGER NOT NULL)");
			await db.run(`CREATE TRIGGER IF NOT EXISTS web_session_added AFTER INSERT ON signins BEGIN ${mark("NEW.token")} END`);
			await db.run(`CREATE TRIGGER IF NOT EXISTS web_session_deleted AFTER DELETE ON signins BEGIN ${mark("OLD.token")} END`);
			await db.run(`CREATE TRIGGER IF NOT EXISTS web_session_password AFTER UPDATE OF password_hash ON users
        WHEN OLD.password_hash<>NEW.password_hash BEGIN
          INSERT INTO web_session_changes(token,stamp) SELECT token,1 FROM signins WHERE user_id=NEW.id
          ON CONFLICT(token) DO UPDATE SET stamp=stamp+1;
        END`);
			if (!exists) await db.run("INSERT OR IGNORE INTO web_session_changes SELECT token,1 FROM signins");
		}));
		await remote((store) => store.prepareWebSessions());
		await sendChanges();
		const records = await remote((store) => store.webSessions(site, Date.now()));
		await db.hold(() => db.tx(async () => {
			for (const session of records) {
				const user = await db.one("SELECT password_hash FROM users WHERE id=? AND active=1", [session.user_id]);
				if (!user || digest(user.password_hash) !== session.fingerprint) {
					await db.run("DELETE FROM signins WHERE token=?", [session.token]);
					await db.run("INSERT OR IGNORE INTO web_session_changes VALUES(?,1)", [session.token]);
					continue;
				}
				if ((await db.run("INSERT OR IGNORE INTO signins VALUES(?,?,?,?,?,?)", [
					session.token,
					session.user_id,
					session.device,
					session.ip,
					session.created_at,
					session.last_seen
				])).changes) await db.run("DELETE FROM web_session_changes WHERE token=?", [session.token]);
			}
		}));
		await sendChanges();
	}
	return {
		restore,
		flush() {
			const work = line.then(sendChanges);
			line = work.catch(() => void 0);
			return work;
		}
	};
}
// server/main.ts
var HERE = import.meta.dirname;
try {
	process.loadEnvFile(path.join(HERE, "settings.env"));
} catch {}
var setting = (name) => (process.env[name] ?? "").trim();
var onRender = setting("RENDER") === "true";
var folder = path.resolve(HERE, setting("EASE_DATA_DIR") || "data");
var file = (name) => path.join(folder, name);
var pause = (seconds) => new Promise((resolve) => {
	setTimeout(resolve, seconds * 1e3);
});
/** For whoever looks after the server. Only the last part of it is kept. */
async function note(text) {
	console.log(text);
	try {
		if ((await stat(file("log.txt")).catch(() => ({ size: 0 }))).size > 5e5) await rename(file("log.txt"), file("log before.txt"));
		await appendFile(file("log.txt"), `${(/* @__PURE__ */ new Date()).toISOString()} ${text}\n`, { mode: 384 });
	} catch {}
}
process.on("uncaughtException", (error) => void note(`Problem: ${error.stack ?? error}`));
process.on("unhandledRejection", (error) => void note(`Problem: ${error?.stack ?? error}`));
/** Writes beside the file first, so a full disk or a power cut cannot leave half of it. */
async function put(name, content) {
	await mkdir(path.dirname(file(name)), { recursive: true });
	try {
		await writeFile(`${file(name)}.part`, content, { mode: 384 });
		await rename(`${file(name)}.part`, file(name));
	} finally {
		await rm(`${file(name)}.part`, { force: true });
	}
}
var kept = async (name) => {
	const text = await readFile(file(name), "utf8").catch(() => null);
	return text === null ? null : JSON.parse(text);
};
/** closed: somebody has to do something on the server first. offline: it only takes a moment, so nobody loses what they were typing. */
var trouble = {
	error: "Ease Service is starting.",
	code: "offline"
};
var hosting = null;
var configureDatabase = null;
var flushSessionChanges = async () => void 0;
var blocked = (error) => {
	trouble = {
		error,
		code: "closed"
	};
};
var setupReply = (status, body) => ({
	status,
	body: JSON.stringify(body)
});
async function ask(asked) {
	if (asked.path === "/api/server-setup") {
		if (!configureDatabase) return setupReply(404, { available: false });
		try {
			const body = JSON.parse(asked.body);
			if (body?.action === "status") return setupReply(200, { available: true });
			if (body?.action !== "connect") return setupReply(400, { error: "Open the database setup form and try again." });
			await configureDatabase(body);
			return setupReply(200, { connected: true });
		} catch (error) {
			return setupReply(400, { error: error instanceof Wrong ? error.message : "Database setup could not be completed. Check the login and try again." });
		}
	}
	if (!hosting || trouble) return {
		status: asked.path === "/api/known" ? 401 : 200,
		body: JSON.stringify({
			ease: 1,
			...trouble
		})
	};
	const result = await hosting.answer(asked);
	if (asked.path === "/api/call") await flushSessionChanges();
	return result;
}
var Wrong = class extends Error {};
function publicAddress() {
	const typed = (setting("EASE_ADDRESS") || (onRender ? setting("RENDER_EXTERNAL_URL") : "")).replace(/\/+$/, "").toLowerCase();
	if (!typed) throw new Wrong("EASE_ADDRESS is missing. It is the address that people open, such as https://service.example.com.");
	if (!/^https:\/\/[a-z0-9.-]+(:\d{1,5})?$/.test(typed)) throw new Wrong("EASE_ADDRESS has to look like https://service.example.com, with https and without a folder.");
	return typed;
}
function databaseLogin(typed, tls = "", ca = "") {
	if (!typed || typed.length > 16384) throw new Wrong("Enter an Ease Service join code or a database connection string.");
	try {
		return {
			...readJoinCode(typed)?.login ?? cleanLogin({ address: typed }),
			...[
				"verify",
				"encrypt",
				"off"
			].includes(tls) ? { tls } : {},
			...ca ? { ca } : {}
		};
	} catch {
		throw new Wrong("That database login could not be read. Check your join code or connection string.");
	}
}
async function savedDatabase() {
	const configured = setting("EASE_DATABASE");
	if (configured) return databaseLogin(configured, setting("EASE_DATABASE_TLS"));
	let saved;
	try {
		saved = await readFile(file("database.json"), "utf8");
	} catch (error) {
		if (error.code === "ENOENT") return null;
		throw new Wrong("The saved database settings are unreadable. Check the server data folder.");
	}
	try {
		return cleanLogin(JSON.parse(saved));
	} catch {
		throw new Wrong("The saved database settings are invalid. Restore database.json or set EASE_DATABASE.");
	}
}
/** Open only for the initial configuration. The shared database must already contain a workspace. */
function waitForDatabase(engine, name, ready) {
	return new Promise((resolve) => {
		let connecting = false;
		configureDatabase = async (body) => {
			if (!configureDatabase) throw new Wrong("This server is already configured. Open the sign-in page.");
			if (connecting) throw new Wrong("Another connection is being tested. Try again shortly.");
			const typed = typeof body.address === "string" ? body.address.trim() : "";
			const tls = typeof body.tls === "string" ? body.tls : "";
			const ca = typeof body.ca === "string" ? body.ca.trim() : "";
			if (![
				"",
				"verify",
				"encrypt",
				"off"
			].includes(tls) || ca.length > 32768) throw new Wrong("Check the TLS settings.");
			const candidate = databaseLogin(typed, tls, ca);
			if (candidate.tls === "off" && !isLocal(candidate.host)) throw new Wrong("Choose TLS for a database on another host.");
			connecting = true;
			try {
				if (!(await engine.look(candidate, false))?.records) throw new Wrong("Enable sharing in your existing Ease Service app before connecting this server.");
				await engine.join(candidate, name);
				configureDatabase = null;
				resolve(candidate);
				await Promise.race([ready, pause(5)]);
			} catch (error) {
				if (error instanceof Wrong) throw error;
				if (error instanceof SyncError && !error.message.startsWith("The shared database reported a problem:")) throw new Wrong(error.message);
				throw new Wrong("The database could not be joined. Check that it already holds a shared Ease Service workspace and that this user can write to it.");
			} finally {
				connecting = false;
			}
		};
	});
}
/** Two programs on the same data would undo each other's work. The system opens this lock by itself when a program ends, however it ends. */
async function alone() {
	for (let tries = 0;; tries++) {
		const lock = new DatabaseSync(file("lock.sqlite3"));
		try {
			lock.exec("PRAGMA busy_timeout=0; PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE");
			return lock;
		} catch (error) {
			lock.close();
			if (error.errcode !== 5) throw error;
			if (tries === 0) await note(`Another Ease Service is still running on this folder. Waiting for it to end.`);
			await pause(1);
		}
	}
}
var end = async () => void 0;
async function run() {
	await mkdir(folder, {
		recursive: true,
		mode: 448
	});
	const authority = await kept("authority.json") ?? await (async () => {
		const made = newAuthority();
		await put("authority.json", JSON.stringify(made));
		return made;
	})();
	let address = "";
	const door = await serveBehind({
		port: Number(setting("PORT")) || 8080,
		host: setting("HOST") || (onRender ? "0.0.0.0" : "127.0.0.1"),
		dist: path.resolve(setting("EASE_PAGES") || path.join(HERE, "pages")),
		authority,
		ask,
		address: () => address,
		well: () => !trouble || configureDatabase !== null,
		setupPage: databaseSetupPage(() => configureDatabase)
	});
	end = () => door.close();
	await note(door.port ? `Ease Service answers on port ${door.port}.` : "Ease Service answers to the web server in front of it.");
	let login;
	try {
		address = publicAddress();
		login = await savedDatabase();
	} catch (error) {
		if (!(error instanceof Wrong)) throw error;
		blocked(error.message);
		return note(`${error.message} Then start Ease Service again.`);
	}
	const lock = await alone();
	const sqlite = openSqlite(file("ease-service.sqlite3"));
	const db = await Db.open({ run: async (steps) => sqlite.run(steps) });
	const desk = new Desk(db);
	const engine = new Engine(db, connect, {
		load: async () => login,
		save: async (saved) => {
			if (!login && saved) await put("database.json", JSON.stringify(saved));
		}
	});
	const host = new Hosting(desk, {
		start: async () => ({
			port: door.port,
			addresses: [],
			print: door.print
		}),
		stop: async () => void 0,
		stay: async () => void 0,
		listen: () => void 0,
		openTunnel: async () => address,
		closeTunnel: async () => void 0
	});
	const baseName = setting("EASE_NAME").slice(0, onRender ? 42 : 60) || "Web server";
	const serviceName = setting("RENDER_SERVICE_NAME").replace(/[^a-zA-Z0-9 -]/g, "").slice(0, 32);
	const name = onRender ? `${baseName} (Render${serviceName ? `: ${serviceName}` : ""})` : baseName;
	const renderId = onRender ? digest(setting("RENDER_SERVICE_ID") || setting("RENDER_EXTERNAL_URL") || address).slice(0, 24) : "";
	const registeredName = renderId ? `${name} [render:${renderId}]` : name;
	const copies = { list: async () => Promise.all((await readdir(file("backups")).catch(() => [])).filter((one) => /^ease-[\w-]+\.ease$/.test(one)).map(async (one) => ({
		name: one,
		size: (await stat(file(`backups/${one}`))).size
	}))) };
	const copy = (one) => {
		if (!/^ease-[\w-]+\.ease$/.test(one)) throw new Error("This backup has no proper name.");
		return `backups/${one}`;
	};
	provide({
		engine,
		host,
		connect,
		device: name,
		kind: "server",
		pickOld: null,
		files: {
			...copies,
			write: (one, bytes) => put(copy(one), bytes),
			read: async (one) => new Uint8Array(await readFile(file(copy(one)))),
			remove: (one) => rm(file(copy(one)), { force: true }),
			where: "on the server, in the folder “backups”"
		},
		secrets: {
			get: async (one) => one === "database" ? JSON.stringify(login) : (await kept("secrets.json"))?.[one] ?? null,
			set: async (one, value) => {
				const { [one]: _, ...rest } = await kept("secrets.json") ?? {};
				await put("secrets.json", JSON.stringify(value === null ? rest : {
					...rest,
					[one]: value
				}));
			}
		}
	});
	let over = false;
	let due;
	let stopSessionWatcher;
	end = async () => {
		over = true;
		stopSessionWatcher?.();
		configureDatabase = null;
		clearInterval(due);
		trouble = {
			error: "Ease Service is starting again.",
			code: "offline"
		};
		await Promise.race([engine.cycle().catch(() => false), pause(4)]);
		await Promise.race([engine.stop(), pause(1)]);
		await Promise.race([flushSessionChanges(), pause(2)]);
		await door.close();
		sqlite.close();
		lock.close();
	};
	let joinedInSetup = false;
	let finishSetup;
	if (!login) {
		if (await db.hold(() => syncStatus(db))) {
			blocked("Restore the database settings for this server. It already has a shared workspace.");
			return note("Restore database.json in the server data folder, or set EASE_DATABASE.");
		}
		blocked("Connect this server to your shared database.");
		const configured = waitForDatabase(engine, registeredName, new Promise((resolve) => {
			finishSetup = resolve;
		}));
		await note(`Database setup is available at ${address}.`);
		login = await configured;
		joinedInSetup = true;
		await note("Joined the shared database from the setup form.");
	}
	/** Joins the shop, however long it takes until the database is there. */
	for (let said = ""; !over && !joinedInSetup;) {
		try {
			if (await db.hold(() => syncStatus(db))) try {
				await engine.cycle();
				break;
			} catch (error) {
				if (!error.stop) break;
				if (!error.gone) throw error;
				await db.hold(async () => {
					const c = await Ctx.open(db);
					c.everything();
					await makeBackup(c, "before-join");
				});
				await engine.end();
				await note("This server was removed from the shared data, or the data was replaced. A copy of what was here is in the folder “backups”.");
			}
			if (!await engine.look(login)) {
				blocked("The shared database is still empty. Put the shop’s data there first: in the app, open Settings, Shared database.");
				if (said !== trouble.error) await note(said = trouble.error);
			} else {
				await engine.join(login, registeredName);
				await note("Joined the shared database.");
				break;
			}
		} catch (error) {
			blocked("The shop’s database cannot be reached yet. The reason is in the file log.txt on the server.");
			if (said !== error.message) await note(`Database: ${said = error.message}`);
		}
		await pause(20);
	}
	if (over) return;
	if (onRender) {
		const workspace = await db.hold(() => db.value("SELECT value FROM sync_state WHERE key='workspace'"));
		if (workspace) {
			const sessions = hostedSessions(db, connect, login, digest(JSON.stringify([address, workspace])));
			try {
				await sessions.restore();
				let warned = false;
				flushSessionChanges = async () => {
					try {
						await sessions.flush();
						warned = false;
					} catch {
						if (!warned) {
							warned = true;
							await note("Could not save remembered sign-ins. They will be retried.");
						}
					}
				};
				stopSessionWatcher = db.subscribe(() => {
					if (!over) flushSessionChanges();
				});
			} catch {
				await note("Could not restore remembered sign-ins. Check that the shared database user can create and write the ease_web_sessions table.");
			}
		}
	}
	await db.hold(async () => {
		await (await Ctx.open(db)).save({ sharing: "1" });
	});
	await host.follow(true, {
		kind: "hosted",
		address
	});
	desk.onSaved = () => engine.nudge();
	let lost = false;
	db.subscribe(() => {
		if (over || engine.lost === lost) return;
		lost = engine.lost;
		if (!lost) {
			trouble = null;
			return;
		}
		blocked("This web version is no longer connected to the shop’s data. Start it again on the server.");
		note("Stopped, because this server was removed from the shared data, or the data was replaced. Start Ease Service again to join anew.");
	});
	engine.start();
	hosting = host;
	trouble = null;
	finishSetup?.();
	await note(`Ready: ${address}`);
	const work = () => void runDue(db).then(({ error }) => {
		if (error) note(`Email or copy: ${error}`);
	}).catch((error) => note(String(error)));
	setTimeout(work, 2e4).unref();
	due = setInterval(work, 9e5);
}
var ending = false;
function leave() {
	if (ending) return;
	ending = true;
	setTimeout(() => process.exit(0), 9e3).unref();
	end().catch((error) => console.error(error)).finally(() => process.exit(0));
}
for (const signal of [
	"SIGTERM",
	"SIGINT",
	"SIGHUP"
]) process.on(signal, leave);
process.on("message", (message) => {
	if (message === "shutdown") leave();
});
globalThis.PhusionPassenger?.on("exit", leave);
run().catch(async (error) => {
	blocked("Ease Service could not start. The reason is in the file log.txt on the server.");
	await note(`Could not start: ${error.stack ?? error}`);
	if (["EADDRINUSE", "EACCES"].includes(error.code ?? "")) process.exit(1);
});
export {};
