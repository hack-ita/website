// Le lingue del sito: porta dentro le traduzioni, scrive i redirect dai vecchi sottodomini, controlla il sito costruito.
//
//   node scripts/lingue.mjs importa bozza.en.md [altra.fr.md ...]   copia le traduzioni e accende la lingua
//   node scripts/lingue.mjs redirect public                         dopo Hugo: righe 301 in cima a public/_redirects
//   node scripts/lingue.mjs controlla public                        dopo Hugo: con un errore esce con 1, così si ferma l'anteprima
//
// Il testo degli articoli è solo dati: si copia, non si interpreta. Nessuna rete, nessuna dipendenza.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Le lingue che hanno avuto un sottodominio (<codice>.hackita.it, servito da GTranslate fino a dicembre 2026).
// Polacco e giapponese nascono nelle cartelle: nessun indirizzo vecchio da salvare.
export const SOTTODOMINI = ["en", "fr", "es", "de", "pt"];
const CONFIG = "config/_default/languages.yaml";
const INIZIO = "# >>> lingue: righe scritte da scripts/lingue.mjs, non modificare";
const FINE = "# <<< lingue";

// ---------------------------------------------------------------- lingue accese

const blocco = (yaml, codice) => new RegExp(`^${codice}:[^\\n]*\\n(?:(?:[ \\t][^\\n]*|#[^\\n]*|)\\n)*`, "m").exec(yaml);

export function lingueAccese(yaml) {
  return [...yaml.matchAll(/^([a-z]{2}):/gm)].map(([, codice]) => codice)
    .filter((codice) => !/^ {2}disabled:\s*true\b/m.test(blocco(yaml, codice)[0]));
}

export function accendi(yaml, codice) {
  const trovato = blocco(yaml, codice);
  if (!trovato) throw new Error(`lingua sconosciuta: ${codice}`);
  const acceso = trovato[0].replace(/^ {2}disabled:\s*true\b.*\n/m, "");
  return yaml.slice(0, trovato.index) + acceso + yaml.slice(trovato.index + trovato[0].length);
}

// ---------------------------------------------------------------- importa

const campo = (testa, nome) => testa.match(new RegExp(`^${nome}:\\s*["']?(.*?)["']?\\s*$`, "m"))?.[1];

export function importa({ sito, bozza, adesso = new Date() }) {
  const nome = path.basename(bozza);
  const codice = nome.match(/\.([a-z]{2})\.md$/)?.[1];
  const config = path.join(sito, CONFIG);
  const yaml = fs.readFileSync(config, "utf8");
  if (!codice || codice === "it" || !blocco(yaml, codice)) throw new Error(`${nome}: lingua sconosciuta`);

  const testo = fs.readFileSync(bozza, "utf8");
  const testa = testo.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n/)?.[1];
  if (!testa) throw new Error(`${nome}: front matter mancante`);
  const chiave = campo(testa, "translationKey") ?? "";
  const file = chiave.match(/^articoli\/([^/\\]+)$/)?.[1];
  if (!file || file.startsWith(".")) throw new Error(`${nome}: translationKey non valida (${chiave})`);
  if (!fs.existsSync(path.join(sito, "content/articoli", `${file}.md`))) {
    throw new Error(`${nome}: manca l'originale italiano content/articoli/${file}.md`);
  }
  const slug = campo(testa, "slug") ?? "";
  if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug)) throw new Error(`${nome}: slug non valido (${slug})`);

  const relativo = `traduzioni/${codice}/articoli/${file}.md`;
  const cartella = path.join(sito, path.dirname(relativo));
  fs.mkdirSync(cartella, { recursive: true });
  for (const altro of fs.readdirSync(cartella)) {
    if (altro === `${file}.md` || !altro.endsWith(".md")) continue;
    const suo = fs.readFileSync(path.join(cartella, altro), "utf8").match(/^---\r?\n([\s\S]*?)\r?\n---/)?.[1] ?? "";
    if (campo(suo, "slug") === slug) throw new Error(`${nome}: lo slug ${slug} è già di ${altro}`);
  }
  // Hugo accoppia le versioni dal nome del file. Una translationKey nel solo file tradotto romperebbe la coppia.
  fs.writeFileSync(path.join(sito, relativo), testo.replace(/^translationKey:.*\r?\n/m, ""));

  const online = campo(testa, "draft") !== "true" && !(Date.parse(campo(testa, "date") ?? "") > adesso.getTime());
  if (online) fs.writeFileSync(config, accendi(yaml, codice));
  return relativo;
}

// ---------------------------------------------------------------- pagine costruite

const attributo = (tag, nome) => {
  const m = tag.match(new RegExp(`\\s${nome}=(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i"));
  return m ? (m[1] ?? m[2] ?? m[3]) : undefined;
};

export function leggiPagina(html) {
  const p = { lang: attributo(html.match(/<html[^>]*>/i)?.[0] ?? "", "lang") ?? "", canonical: "", noindex: false, versioni: {} };
  const fine = html.search(/<\/head>|<body/i);
  const testa = fine < 0 ? html : html.slice(0, fine);
  for (const [tag] of testa.matchAll(/<(?:link|meta)\s[^>]*>/gi)) {
    const rel = attributo(tag, "rel");
    if (rel === "canonical") p.canonical = attributo(tag, "href") ?? "";
    else if (rel === "alternate" && attributo(tag, "hreflang")) p.versioni[attributo(tag, "hreflang")] = attributo(tag, "href");
    else if (/refresh/i.test(attributo(tag, "http-equiv") ?? "")) return { ...p, canonical: "", versioni: {} }; // solo un rinvio
    else if (attributo(tag, "name") === "robots" && /noindex/.test(attributo(tag, "content") ?? "")) p.noindex = true;
  }
  return p;
}

/** La lingua della cartella: /en/articles/x/ → "en"; le pagine italiane stanno alla radice → null. */
export const linguaDi = (indirizzo) => new URL(indirizzo).pathname.match(/^\/([a-z]{2})\//)?.[1] ?? null;

function* paginePubblicate(pubblico, cartella = "") {
  for (const voce of fs.readdirSync(path.join(pubblico, cartella), { withFileTypes: true })) {
    const relativo = path.posix.join(cartella, voce.name);
    if (voce.isDirectory()) {
      if (!cartella && ["admin", "pagefind", "images", "videos"].includes(voce.name)) continue;
      yield* paginePubblicate(pubblico, relativo);
    } else if (voce.name === "index.html") {
      const html = fs.readFileSync(path.join(pubblico, relativo), "utf8");
      yield { percorso: `/${relativo.slice(0, -"index.html".length)}`, html, ...leggiPagina(html) };
    }
  }
}

// ---------------------------------------------------------------- redirect

const senzaBarra = (p) => (p.length > 1 ? p.replace(/\/+$/, "") : p);

let ultime = { testo: null, regole: [] }; // con migliaia di pagine lo stesso file si interroga migliaia di volte

function regole(testo) {
  if (ultime.testo === testo) return ultime.regole;
  const lette = testo.split("\n").map((riga) => riga.replace(/(^|\s)#.*$/, "").trim().split(/\s+/)).filter((r) => r.length >= 2)
    .map(([da, a, stato = "301"]) => {
      const origine = /^https?:/.test(da) ? new URL(da) : null;
      const modello = origine ? da.slice(origine.origin.length) || "/" : da;
      return { da, host: origine?.host, modello, a, stato: Number.parseInt(stato, 10), forzata: stato.endsWith("!") };
    });
  ultime = { testo, regole: lette };
  return lette;
}

/** Come Netlify: vale la prima riga che corrisponde, la barra finale non conta, un file esistente vince sulle righe senza "!". */
export function trova(testo, indirizzo, esiste = () => false) {
  const url = new URL(indirizzo);
  const qui = senzaBarra(url.pathname);
  for (const { host, modello, a, stato, forzata } of regole(testo)) {
    if (host && host !== url.host) continue;
    let splat = "";
    if (modello.endsWith("/*")) {
      const base = modello.slice(0, -2);
      if (qui !== base && !`${qui}/`.startsWith(`${base}/`)) continue;
      splat = url.pathname.slice(base.length + 1);
    } else if (senzaBarra(modello) !== qui) continue;
    if (!forzata && esiste(url.pathname)) return null;
    return { to: a.replace(":splat", splat), status: stato };
  }
  return null;
}

/** Una riga 301 per ogni pagina tradotta, più una per ogni vecchio indirizzo italiano che già rimandava a quella pagina. */
export function righe(pagine, statiche) {
  const vecchi = new Map();
  for (const { da, a } of regole(statiche)) {
    if (!da.startsWith("/") || !a.startsWith("/") || /[*:]/.test(da + a)) continue;
    vecchi.set(senzaBarra(a), [...(vecchi.get(senzaBarra(a)) ?? []), senzaBarra(da)]);
  }
  const fatte = new Set();
  for (const { canonical, versioni, noindex } of pagine) {
    const codice = canonical && linguaDi(canonical);
    if (!codice || noindex || !versioni.it || !SOTTODOMINI.includes(codice)) continue;
    const italiano = senzaBarra(new URL(versioni.it).pathname);
    for (const da of [italiano, ...(vecchi.get(italiano) ?? [])]) {
      fatte.add(`https://${codice}.hackita.it${da}  ${canonical}  301!`);
    }
  }
  return [...fatte].sort();
}

export function nuoviRedirect(statiche, pagine) {
  const taglia = (testo, da) => {
    const i = testo.indexOf(INIZIO, da);
    if (i < 0) return testo;
    const f = testo.indexOf(FINE, i) + FINE.length + 1;
    return taglia(testo.slice(0, i) + testo.slice(f), i);
  };
  const base = taglia(statiche, 0);
  const lingue = [...new Set(pagine.map((p) => p.canonical && linguaDi(p.canonical)).filter(Boolean))].sort();
  if (!lingue.length) return base;
  const sopra = [INIZIO, ...righe(pagine, base), FINE, ""].join("\n");
  const sotto = [INIZIO, ...lingue.map((l) => `/${l}/*  /${l}/404.html  404`), FINE, ""].join("\n");
  return sopra + base + (base.endsWith("\n") ? "" : "\n") + sotto;
}

// ---------------------------------------------------------------- controlla

const testi = (codice) => {
  const file = new URL(`../i18n/${codice}.yaml`, import.meta.url);
  if (!fs.existsSync(file)) return [];
  return [...fs.readFileSync(file, "utf8").matchAll(/^[a-z0-9_]+:\s*"((?:[^"\\]|\\.)*)"\s*$/gm)].map(([, v]) => JSON.parse(`"${v}"`));
};
const decodifica = (s) => s.replace(/&#39;|&rsquo;/g, "'").replace(/&#34;|&quot;/g, '"').replace(/&amp;/g, "&");

const LETTI = /\s(?:aria-label|placeholder|title|alt|data-title|data-description|oninvalid|oninput)=(?:"([^"]*)"|'([^']*)'|([^\s>]+))/g;
const soloTesto = (s) => s.replace(/<[^>]*>/g, "\n").split("\n");

/** Quello che una persona o Google legge: testi, etichette e dati strutturati, non i nomi dei campi o i valori tecnici. */
function letti(html) {
  const pezzi = [];
  const dentro = (v, chiave) => {
    if (typeof v === "string") { if (chiave !== "value") pezzi.push(v); }
    else if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) dentro(x, k);
  };
  const resto = html
    .replace(/<script[^>]*type=["']?application\/(?:ld\+)?json["']?[^>]*>([\s\S]*?)<\/script>/g, (_, j) => {
      try { dentro(JSON.parse(j)); } catch { /* non è JSON: lo dicono altri controlli */ }
      return "";
    })
    .replace(/<(script|style)\b[\s\S]*?<\/\1>/g, "");
  const senzaAttributi = resto.replace(LETTI, (_, a, b, c) => { pezzi.push(...soloTesto(decodifica(a ?? b ?? c ?? ""))); return ""; });
  return [...pezzi, ...soloTesto(decodifica(senzaAttributi))].map((s) => s.trim()).filter(Boolean);
}

/** I testi italiani dei modelli che compaiono in una pagina straniera, fuori dal testo dell'articolo. */
function italianoRimasto(html, codice, memoria) {
  if (!memoria.has(codice)) {
    const suoi = new Set(testi(codice));
    memoria.set(codice, [...new Set(testi("it"))].filter((v) => v.length >= 5 && !suoi.has(v) && !/\{\{/.test(v)));
  }
  const fuori = letti(html.replace(/<div[^>]*\bclass=(?:"[^"]*\bprose\b[^"]*"|prose)[^>]*>[\s\S]*?<\/article>/g, ""));
  const interi = new Set(fuori);
  const unito = fuori.join("\n");
  const lettera = /[\p{L}\p{N}]/u;
  return memoria.get(codice).filter((v) => {
    if (interi.has(v)) return true;
    if (!/\s/.test(v)) return false; // una parola sola conta quando è tutta l'etichetta
    for (let i = unito.indexOf(v); i >= 0; i = unito.indexOf(v, i + 1)) {
      if (!lettera.test(unito[i - 1] ?? " ") && !lettera.test(unito[i + v.length] ?? " ")) return true;
    }
    return false;
  });
}

export function controlla(pubblico) {
  const errori = [];
  const pagine = new Map();
  const memoria = new Map();
  for (const { html, ...p } of paginePubblicate(pubblico)) {
    const codice = p.percorso.match(/^\/([a-z]{2})\//)?.[1] ?? null;
    if (codice && p.canonical) {
      for (const v of italianoRimasto(html, codice, memoria)) errori.push(`${p.percorso}: testo italiano «${v}»`);
    }
    pagine.set(p.percorso, { ...p, codice });
  }
  const redirect = fs.existsSync(path.join(pubblico, "_redirects")) ? fs.readFileSync(path.join(pubblico, "_redirects"), "utf8") : "";
  const esiste = (p) => pagine.has(p.endsWith("/") ? p : `${p}/`);
  const articoli = new Map();

  for (const p of pagine.values()) {
    const { percorso, codice, versioni } = p;
    const stranieri = Object.keys(versioni).filter((l) => l !== "x-default");
    if (codice && p.canonical) {
      articoli.set(codice, (articoli.get(codice) ?? 0) + (/^\/[a-z]{2}\/[^/]+\/[^/]+\/$/.test(percorso) ? 1 : 0));
      if (p.lang !== codice) errori.push(`${percorso}: lang="${p.lang}" invece di "${codice}"`);
      if (new URL(p.canonical).pathname !== percorso) errori.push(`${percorso}: canonical verso ${p.canonical}`);
      if (p.noindex) {
        if (stranieri.length) errori.push(`${percorso}: noindex con hreflang`);
        continue;
      }
      if (versioni[codice] !== p.canonical) errori.push(`${percorso}: hreflang di se stessa mancante`);
      if (!versioni.it) { errori.push(`${percorso}: manca l'originale italiano negli hreflang`); continue; }
      if (versioni["x-default"] !== versioni.it) errori.push(`${percorso}: x-default non è l'italiano`);
      if (SOTTODOMINI.includes(codice)) {
        const vecchio = `https://${codice}.hackita.it${new URL(versioni.it).pathname}`;
        for (const da of [vecchio, senzaBarra(vecchio)]) {
          const arrivo = trova(redirect, da, esiste);
          if (arrivo?.to !== p.canonical || arrivo.status !== 301) errori.push(`${da}: il redirect va a ${arrivo?.to ?? "nulla"}`);
        }
      }
      if (trova(redirect, p.canonical, esiste)) errori.push(`${percorso}: l'indirizzo nuovo rimanda ancora altrove`);
    }
    if (stranieri.length < 2) continue;
    for (const lingua of stranieri) {
      const altra = pagine.get(new URL(versioni[lingua]).pathname);
      if (!altra) errori.push(`${percorso}: hreflang ${lingua} verso una pagina che non c'è (${versioni[lingua]})`);
      else if (JSON.stringify(Object.entries(altra.versioni).sort()) !== JSON.stringify(Object.entries(versioni).sort())) {
        errori.push(`${percorso}: ${versioni[lingua]} non ricambia gli stessi hreflang`);
      }
    }
  }
  for (const [codice, quanti] of articoli) if (!quanti) errori.push(`/${codice}/: lingua accesa senza articoli pubblicati`);
  return errori;
}

// ---------------------------------------------------------------- comandi

function comando([quale, ...resto]) {
  if (quale === "importa" && resto.length) {
    for (const bozza of resto) console.log(importa({ sito: process.cwd(), bozza }));
    return 0;
  }
  const pubblico = resto[0] ?? "public";
  if (quale === "redirect") {
    const file = path.join(pubblico, "_redirects");
    const prima = fs.readFileSync(file, "utf8");
    const pagine = [...paginePubblicate(pubblico)].map(({ canonical, versioni, noindex }) => ({ canonical, versioni, noindex }));
    const dopo = nuoviRedirect(prima, pagine);
    if (dopo !== prima) fs.writeFileSync(file, dopo);
    console.log(`lingue: ${righe(pagine, prima).length} redirect dai vecchi sottodomini`);
    return 0;
  }
  if (quale === "controlla") {
    const errori = controlla(pubblico);
    for (const e of errori.slice(0, 40)) console.error(e);
    console.log(`lingue: ${errori.length} errori`);
    // In produzione si limita a dirlo: una traduzione sbagliata non deve fermare la pubblicazione degli articoli italiani
    return errori.length && process.env.CONTEXT !== "production" ? 1 : 0;
  }
  console.error("uso: node scripts/lingue.mjs importa <bozza.en.md ...> | redirect [public] | controlla [public]");
  return 2;
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) process.exitCode = comando(process.argv.slice(2));
