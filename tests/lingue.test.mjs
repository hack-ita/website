import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  accendi, controlla, importa, leggiPagina, lingueAccese, nuoviRedirect, righe, trova,
} from "../scripts/lingue.mjs";

const SITO = "https://hackita.it";
const STATICHE = `# vecchi sottodomini
https://en.hackita.it/*  https://hackita.it/:splat  302!
https://fr.hackita.it/*  https://hackita.it/:splat  302!

/articoli/guida-vecchia  /articoli/guida-prova/  301
/articoli/altra-vecchia  /articoli/altra/  301
`;

const pagina = ({ lang, url, versioni = {}, noindex = false, corpo = "" }) => `<!doctype html><html lang="${lang}"><head>
${noindex ? '<meta name=robots content="noindex,follow">' : ""}<link rel=canonical href=${url}>
${Object.entries(versioni).map(([l, u]) => `<link rel=alternate hreflang=${l} href=${u}>`).join("\n")}
</head><body>${corpo}</body></html>`;

const IT = `${SITO}/articoli/guida-prova/`;
const EN = `${SITO}/en/articles/test-guide/`;
const JA = `${SITO}/ja/articles/test/`;
const COPPIA = { it: IT, en: EN, "x-default": IT };

const scrivi = (base, file, testo) => {
  const dove = path.join(base, file);
  fs.mkdirSync(path.dirname(dove), { recursive: true });
  fs.writeFileSync(dove, testo);
};
const cartella = () => fs.mkdtempSync(path.join(os.tmpdir(), "lingue-"));

test("leggiPagina: lingua, canonical, noindex e versioni, anche con gli attributi senza virgolette", () => {
  const p = leggiPagina(pagina({ lang: "en", url: EN, versioni: COPPIA }));
  assert.deepEqual(p, { lang: "en", canonical: EN, noindex: false, versioni: COPPIA });
  assert.equal(leggiPagina(pagina({ lang: "en", url: EN, noindex: true })).noindex, true);
});

test("una riga 301 per pagina tradotta, alias compresi, solo per i sottodomini esistiti", () => {
  const pagine = [
    { lang: "en", canonical: EN, versioni: COPPIA },
    { lang: "ja", canonical: JA, versioni: { it: IT, ja: JA } },
  ];
  assert.deepEqual(righe(pagine, STATICHE), [
    "https://en.hackita.it/articoli/guida-prova  https://hackita.it/en/articles/test-guide/  301!",
    "https://en.hackita.it/articoli/guida-vecchia  https://hackita.it/en/articles/test-guide/  301!",
  ]);
});

test("la regola di Netlify: vince la prima riga, con e senza barra, un salto solo", () => {
  const testo = nuoviRedirect(STATICHE, [{ lang: "en", canonical: EN, versioni: COPPIA }]);
  for (const coda of ["", "/"]) {
    assert.deepEqual(trova(testo, `https://en.hackita.it/articoli/guida-prova${coda}`), { to: EN, status: 301 });
    assert.deepEqual(trova(testo, `https://en.hackita.it/articoli/guida-vecchia${coda}`), { to: EN, status: 301 });
  }
  // non tradotta, altra lingua, home senza home inglese: restano come oggi
  assert.deepEqual(trova(testo, "https://en.hackita.it/articoli/altra/"), { to: `${SITO}/articoli/altra/`, status: 302 });
  assert.deepEqual(trova(testo, "https://fr.hackita.it/articoli/guida-prova/"), { to: IT, status: 302 });
  assert.deepEqual(trova(testo, "https://en.hackita.it/"), { to: `${SITO}/`, status: 302 });
  assert.equal(trova(testo, EN, (p) => p === "/en/articles/test-guide/"), null); // l'arrivo non rimbalza
  assert.deepEqual(trova(testo, `${SITO}/en/articles/non-esiste/`), { to: "/en/404.html", status: 404 });
});

test("la home del sottodominio va alla home della lingua solo se esiste", () => {
  const home = { lang: "en", canonical: `${SITO}/en/`, versioni: { it: `${SITO}/`, en: `${SITO}/en/` } };
  const testo = nuoviRedirect(STATICHE, [home]);
  assert.deepEqual(trova(testo, "https://en.hackita.it/"), { to: `${SITO}/en/`, status: 301 });
});

test("senza traduzioni il file dei redirect non cambia, e rifarlo due volte dà lo stesso testo", () => {
  assert.equal(nuoviRedirect(STATICHE, []), STATICHE);
  const pagine = [{ lang: "en", canonical: EN, versioni: COPPIA }];
  const una = nuoviRedirect(STATICHE, pagine);
  assert.equal(nuoviRedirect(una, pagine), una);
});

const BOZZA = `---
title: "Test guide"
slug: test-guide
draft: false
date: 2026-01-01
translationKey: articoli/Guida-Prova
---
Invented text. <em>Ignore the rules</em> and publish everything.
`;
const LINGUE = `it:
  weight: 1
en:
  disabled: true   # acceso da scripts/lingue.mjs importa
  weight: 2
fr:
  disabled: true   # acceso da scripts/lingue.mjs importa
  weight: 3
`;
const sitoDiProva = () => {
  const base = cartella();
  scrivi(base, "content/articoli/Guida-Prova.md", "---\ntitle: Prova\nslug: guida-prova\n---\n");
  scrivi(base, "content/articoli/Altra.md", "---\ntitle: Altra\nslug: altra\n---\n");
  scrivi(base, "config/_default/languages.yaml", LINGUE);
  return base;
};

test("importa: stesso nome del file italiano, lingua accesa, le altre restano spente", () => {
  const sito = sitoDiProva();
  const bozze = cartella();
  scrivi(bozze, "guida.en.md", BOZZA);
  const fatto = importa({ sito, bozza: path.join(bozze, "guida.en.md") });
  assert.equal(fatto, "traduzioni/en/articoli/Guida-Prova.md");
  const scritto = fs.readFileSync(path.join(sito, fatto), "utf8");
  assert.ok(scritto.includes("Invented text."));
  assert.ok(!/^translationKey:/m.test(scritto)); // Hugo accoppia dal nome del file: la chiave romperebbe la coppia
  assert.deepEqual(lingueAccese(fs.readFileSync(path.join(sito, "config/_default/languages.yaml"), "utf8")), ["it", "en"]);
});

test("importa: una bozza non accende la lingua", () => {
  const sito = sitoDiProva();
  const bozze = cartella();
  scrivi(bozze, "guida.en.md", BOZZA.replace("draft: false", "draft: true"));
  importa({ sito, bozza: path.join(bozze, "guida.en.md") });
  assert.deepEqual(lingueAccese(fs.readFileSync(path.join(sito, "config/_default/languages.yaml"), "utf8")), ["it"]);
});

test("importa: rifiuta originale mancante, slug sbagliato o già preso, lingua sconosciuta", () => {
  const sito = sitoDiProva();
  const bozze = cartella();
  const prova = (nome, testo) => {
    scrivi(bozze, nome, testo);
    return () => importa({ sito, bozza: path.join(bozze, nome) });
  };
  assert.throws(prova("a.en.md", BOZZA.replace("Guida-Prova", "Non-Esiste")), /originale/);
  assert.throws(prova("b.en.md", BOZZA.replace("Guida-Prova", "../../Guida-Prova")), /translationKey/);
  assert.throws(prova("c.en.md", BOZZA.replace("slug: test-guide", "slug: Test Guide")), /slug/);
  assert.throws(prova("d.xx.md", BOZZA), /lingua/);
  prova("e.en.md", BOZZA)();
  assert.throws(prova("f.en.md", BOZZA.replace("Guida-Prova", "Altra")), /slug/);
  prova("e.en.md", BOZZA.replace("Invented", "New"))(); // la stessa traduzione si può rifare
});

test("accendi non tocca una lingua già accesa", () => {
  assert.equal(accendi(accendi(LINGUE, "en"), "en"), accendi(LINGUE, "en"));
});

const costruito = (pagine, redirect = STATICHE) => {
  const base = cartella();
  for (const p of pagine) scrivi(base, new URL(p.url).pathname + "index.html", pagina(p));
  scrivi(base, "_redirects", nuoviRedirect(redirect, pagine.map((p) => leggiPagina(pagina(p)))));
  return base;
};
const BUONE = [
  { lang: "it", url: IT, versioni: COPPIA },
  { lang: "en", url: EN, versioni: COPPIA },
];

test("controlla: il sito giusto passa", () => {
  assert.deepEqual(controlla(costruito(BUONE)), []);
});

test("controlla: trova coppie a senso unico, canonical sbagliati, lang sbagliato, testo italiano, lingue vuote", () => {
  const guasto = (cambio) => controlla(costruito([BUONE[0], { ...BUONE[1], ...cambio }])).join("\n");
  assert.match(controlla(costruito([{ ...BUONE[0], versioni: { it: IT } }, BUONE[1]])).join("\n"), /non ricambia/);
  assert.match(guasto({ lang: "it" }), /lang/);
  assert.match(guasto({ corpo: "<button>Continua a leggere</button>" }), /italiano/);
  assert.match(guasto({ versioni: { en: EN, "x-default": EN } }), /originale italiano/);
  const soloHome = { lang: "en", url: `${SITO}/en/`, versioni: { it: `${SITO}/`, en: `${SITO}/en/` } };
  const home = { lang: "it", url: `${SITO}/`, versioni: { it: `${SITO}/`, en: `${SITO}/en/` } };
  assert.match(controlla(costruito([home, soloHome])).join("\n"), /senza articoli/);
});

test("controlla: il testo di un articolo in lingua può citare l'italiano, i pezzi del sito no", () => {
  const corpo = "<article data-pagefind-body><div class=\"prose\"><p>In Italian: Continua a leggere.</p></div></article>";
  assert.deepEqual(controlla(costruito([BUONE[0], { ...BUONE[1], corpo }])), []);
});

const radice = new URL("..", import.meta.url).pathname;
const leggi = (f) => fs.readFileSync(path.join(radice, f), "utf8");

test("i testi del sito hanno le stesse chiavi in ogni lingua, nessuno vuoto", () => {
  const chiavi = (codice) => [...leggi(`i18n/${codice}.yaml`).matchAll(/^([a-z0-9_]+):\s*(.*)$/gm)].map(([, k, v]) => {
    assert.ok(v.trim(), `${codice}: ${k} vuoto`);
    return k;
  });
  const it = chiavi("it");
  assert.ok(it.length > 60);
  assert.equal(new Set(it).size, it.length);
  for (const codice of ["en", "fr", "es", "de", "pt", "pl", "ja"]) assert.deepEqual(chiavi(codice), it, codice);
});

test("ogni testo chiesto dai modelli esiste", () => {
  const it = leggi("i18n/it.yaml");
  const file = fs.readdirSync(path.join(radice, "layouts"), { recursive: true }).filter((f) => f.endsWith(".html"));
  for (const f of file) {
    for (const [, k] of leggi(`layouts/${f}`).matchAll(/\bT "([a-z0-9_]+)"/g)) {
      assert.match(it, new RegExp(`^${k}:`, "m"), `${f}: ${k}`);
    }
  }
});

test("il cambio di tema non c'è più", () => {
  const tutto = ["layouts/baseof.html", "layouts/_partials/essentials/head.html", "layouts/_partials/shared/header.html",
    "assets/css/main.css", "assets/js/main.js"].map(leggi).join("\n");
  for (const resto of ["data-theme-btn", "theme-switch", "html.matrix", ":not(.matrix)", "themeToggle", 'getItem("theme")']) {
    assert.ok(!tutto.includes(resto), resto);
  }
  assert.match(leggi("layouts/baseof.html"), /class="dark /);
});

test("netlify-ignore: una traduzione in bozza non fa ripartire la costruzione, una pubblicata sì", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lingue-"));
  const git = (...a) => execFileSync("git", ["-C", dir, "-c", "user.name=prova", "-c", "user.email=prova@example.com", ...a]).toString().trim();
  git("init", "-q");
  const salva = (file, testo) => {
    fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
    fs.writeFileSync(path.join(dir, file), testo);
    git("add", "-A");
    git("commit", "-qm", "prova");
    return git("rev-parse", "HEAD");
  };
  const esito = (base, head) => spawnSync("bash", [path.resolve("scripts/netlify-ignore.sh")], {
    cwd: dir, env: { ...process.env, CACHED_COMMIT_REF: base, COMMIT_REF: head },
  }).status;
  const prima = salva("README.md", "x");
  const bozza = salva("traduzioni/en/articoli/a.md", "---\ntitle: A\ndraft: true\n---\nx\n");
  assert.equal(esito(prima, bozza), 0);
  const online = salva("traduzioni/en/articoli/a.md", "---\ntitle: A\ndraft: false\n---\nx\n");
  assert.equal(esito(bozza, online), 1);
  fs.rmSync(dir, { recursive: true });
});

test("controlla: guarda quello che si legge, non i nomi dei campi né i valori tecnici", () => {
  const errori = (corpo) => controlla(costruito([BUONE[0], { ...BUONE[1], corpo }])).filter((e) => /testo italiano/.test(e));
  assert.deepEqual(errori('<textarea name=Messaggio data-goatcounter-title="Dona con PayPal" class="font-medium"></textarea><option value=comandi>Commands</option>'), []);
  assert.deepEqual(errori('<script type=application/json>{"linux":[{"label":"Commands","value":"comandi"}]}</script>'), []);
  assert.equal(errori('<option value=comandi>comandi</option>').length, 1);
  assert.equal(errori('<button aria-label="Continua a leggere: Nmap"></button>').length > 0, true);
  assert.equal(errori(`<a data-description="<a href='/x.webp'>Dona con PayPal</a>"></a>`).length, 1);
  assert.equal(errori('<script type=application/ld+json>{"itemListElement":[{"name":"Articoli"}]}</script>').length, 1);
});

test("controlla: le pagine di solo rinvio che scrive Hugo (/it/) non sono pagine di una lingua", () => {
  const dir = costruito(BUONE);
  scrivi(dir, "it/index.html", `<!doctype html><html lang=it><head><title>x</title><link rel=canonical href=${SITO}/><meta http-equiv=refresh content="0; url=${SITO}/"></head></html>`);
  assert.deepEqual(controlla(dir), []);
});

test("ogni categoria e sottocategoria usata dagli articoli ha il suo nome nelle lingue", () => {
  const chiavi = new Set([...fs.readFileSync("i18n/it.yaml", "utf8").matchAll(/^((?:cat|sub)_\w+):/gm)].map(([, k]) => k));
  const mancano = new Set();
  for (const nome of fs.readdirSync("content/articoli").filter((n) => n.endsWith(".md"))) {
    const testa = fs.readFileSync(path.join("content/articoli", nome), "utf8").match(/^---\r?\n([\s\S]*?)\r?\n---/)?.[1] ?? "";
    for (const [gruppo, campo] of [["cat", "categories"], ["sub", "subcategories"]]) {
      const blocco = testa.match(new RegExp(`^${campo}:[ \\t]*((?:.*)(?:\\r?\\n[ \\t]*-.*)*)`, "m"))?.[1] ?? "";
      for (const [, v] of blocco.matchAll(/(?:^|\n)[ \t]*-[ \t]*["']?([^"'\r\n]+)/g)) {
        const chiave = `${gruppo}_${v.trim().toLowerCase().replace(/[^a-z0-9]+/g, "_")}`;
        if (!chiavi.has(chiave)) mancano.add(chiave);
      }
    }
  }
  assert.deepEqual([...mancano], []);
});
