"use strict";

/* ===========================
  OPTIMIZED FOR PRODUCTION
  - Reduced main thread blocking
  - Deferred non-critical features
  - Improved LCP/FCP metrics
=========================== */

const DEBUG = false;
const log = (...args) => DEBUG && console.log("LOG:", ...args);
const warn = (...args) => DEBUG && console.warn("WARN:", ...args);
const error = (...args) => console.error("ERROR:", ...args);

// The words this file writes on the page, in the language of the page (layouts/_partials/essentials/testi-js.html)
let TESTI = {};
try { TESTI = JSON.parse(document.getElementById("testi").textContent); } catch (e) {}

// User-facing notification. Prefers the non-blocking toast, but falls back to
// alert() so feedback is never lost if #toast-container is absent (the Toast
// module only defines window.showToast when that container exists).
const notify = (message, type = "success") => {
  if (typeof window.showToast === "function") window.showToast(message, type);
  else alert(message);
};

// Global error handling (passive)
window.addEventListener(
  "error",
  (e) => error("GLOBAL ERROR:", e.message, e.filename, e.lineno),
  { passive: true }
);
window.addEventListener(
  "unhandledrejection",
  (e) => error("PROMISE ERROR:", e.reason),
  { passive: true }
);

/* ===========================
  FEATURE PRIORITIES
  Critical = Load immediately (affects UX)
  Deferred = Load after paint (visual enhancements)
=========================== */
const FEATURES = {
  // CRITICAL (blocking)
  menu: true,
  header: true,
  captcha: true,

  // DEFERRED (non-blocking)
  typewriter: true,
  grid: false,
  counters: true,
  codeCopy: true,
  backToTop: true,
  readingProgress: true,
  sideBar: true,
  search: true,
  filters: true,
  swiper: true,
  glightbox: true,
  newsletter: true,
  faq: true,
};

// Cache DOM queries
const DOM = {};
const $ = (sel, ctx = document) => ctx.querySelector(sel);
const $$ = (sel, ctx = document) => ctx.querySelectorAll(sel);

// Safe execution wrapper
const safe = (fn, name) => {
  try {
    fn();
  } catch (e) {
    error(`${name} error:`, e);
  }
};

// Defer execution until idle
const defer = (fn, timeout = 100) => {
  if ("requestIdleCallback" in window) {
    requestIdleCallback(fn, { timeout });
  } else {
    setTimeout(fn, timeout);
  }
};

/* ===========================
  CRITICAL PATH - LOAD IMMEDIATELY
=========================== */
const initCritical = () => {
  // Cache critical elements
  DOM.menuToggler = $(".menuToggler");
  DOM.menu = $(".menu");
  DOM.header = $(".header");
  DOM.headerBar = $(".headerBar");

  // MENU TOGGLE
  if (FEATURES.menu && DOM.menuToggler && DOM.menu) {
    DOM.menuToggler.addEventListener(
      "click",
      () => {
        DOM.menuToggler.classList.toggle("gap-y-3");
        DOM.menuToggler.children[0]?.classList.toggle("rotate-45");
        DOM.menuToggler.children[1]?.classList.toggle("-rotate-45");
        DOM.menu.classList.toggle("translate-y-10");
        DOM.menu.classList.toggle("pointer-events-none");
        DOM.menu.classList.toggle("opacity-0");
        document.body.classList.toggle("overflow-hidden");
      },
      { passive: true }
    );
    log("Menu initialized");
  }

  // The theme switch is gone (the site is always dark): forget the choice it saved
  try { localStorage.removeItem("theme"); } catch (e) {}

  // LANGUAGE SELECTOR: it opens and closes by itself (<details>); here only Escape and "the reader went elsewhere"
  safe(() => {
    const box = $("[data-lingue]");
    if (!box) return;
    document.addEventListener("keydown", (e) => {
      if (e.key !== "Escape" || !box.open) return;
      const inside = box.contains(document.activeElement);
      box.open = false;
      if (inside) box.querySelector("summary").focus();
    });
    ["click", "focusin"].forEach((type) =>
      document.addEventListener(type, (e) => { if (!box.contains(e.target)) box.open = false; }),
    );
  }, "Languages");

  // HEADER SCROLL (throttled)
  if (FEATURES.header && DOM.header && DOM.headerBar) {
    let ticking = false;
    const handleScroll = () => {
      DOM.header.classList.toggle("header-glass", window.scrollY > 0);
      ticking = false;
    };

    handleScroll();
    window.addEventListener(
      "scroll",
      () => {
        if (!ticking) {
          requestAnimationFrame(handleScroll);
          ticking = true;
        }
      },
      { passive: true }
    );
    log("Header scroll enabled");
  }

  // CAPTCHA INITIALIZATION
  if (FEATURES.captcha) {
    safe(() => {
      const forms = $$('[data-captcha-form]');
      
      if (!forms.length) return;

      forms.forEach(form => {
        const captchaBox = form.querySelector('.captcha-container');
        const checkbox = form.querySelector('.checkbox-wrapper');
        const spinner = form.querySelector('.spinner');
        const checkmark = form.querySelector('.checkmark');
        const captchaWrapper = form.querySelector('.captcha-wrapper');
        const submitButton = form.querySelector('.submit-btn');
        
        if (!captchaBox || !checkbox || !spinner || !checkmark || !captchaWrapper || !submitButton) {
          warn('Captcha: Missing required elements in form');
          return;
        }

        let captchaVerified = false;
        
        // Captcha click handler
        captchaBox.addEventListener('click', function(e) {
          if (captchaVerified) return;
          
          // Disable further clicks
          this.style.pointerEvents = 'none';
          
          // Show checking state
          checkbox.classList.add('checking');
          spinner.classList.add('show');
          
          // Simulate verification process (1.5-2.5 seconds)
          const verificationTime = 1500 + Math.random() * 1000;
          
          setTimeout(() => {
            // Hide spinner
            spinner.classList.remove('show');
            
            // Show success state
            checkbox.classList.remove('checking');
            checkbox.classList.add('verified');
            checkmark.classList.add('show');
            
            captchaVerified = true;
            
            // After a short delay, fade out captcha and show button
            setTimeout(() => {
              captchaWrapper.classList.add('captcha-fade-out');
              
              setTimeout(() => {
                captchaWrapper.style.display = 'none';
                submitButton.style.display = 'inline-flex';
                submitButton.classList.remove('hidden', 'submit-hidden');
                submitButton.classList.add('button-enter');
              }, 400);
            }, 800);
          }, verificationTime);
        }, { passive: true });
      });

      log(`Captcha initialized (${forms.length} forms)`);
    }, "Captcha");
  }
};

/* ===========================
  DEFERRED FEATURES - LOAD AFTER PAINT
=========================== */
const initDeferred = () => {
  // TYPEWRITER EFFECT
  defer(
    () =>
      safe(() => {
        if (!FEATURES.typewriter) return;

        const dataContainer = $("#typewriter-data");
        const target = $("#typewriter");
        if (!dataContainer || !target) return;

        const words = Array.from(dataContainer.children)
          .map((s) => s.textContent.trim())
          .filter(Boolean);
        if (!words.length) return;

        // Reserve the width of the longest word: the sentence around it never re-wraps while words are typed
        target.style.display = "inline-block";
        target.style.textAlign = "center";
        let widest = 0;
        for (const w of words) {
          target.textContent = w;
          widest = Math.max(widest, target.getBoundingClientRect().width);
        }
        target.style.minWidth = `${Math.ceil(widest)}px`;
        target.style.maxWidth = "100%";
        target.textContent = "";

        let wordIndex = 0,
          charIndex = 0,
          isDeleting = false,
          pendingPause = false;
        const TYPING_SPEED = 90,
          DELETING_SPEED = 50,
          HOLD_AFTER_TYPE = 2200,
          HOLD_AFTER_DELETE = 400;

        const typeEffect = () => {
          const word = words[wordIndex];
          let delay = isDeleting ? DELETING_SPEED : TYPING_SPEED;

          if (!isDeleting) {
            if (charIndex < word.length) {
              target.textContent = word.substring(0, ++charIndex);
            } else {
              if (!pendingPause) {
                pendingPause = true;
                delay = HOLD_AFTER_TYPE;
              } else {
                pendingPause = false;
                isDeleting = true;
              }
            }
          } else {
            if (charIndex > 0) {
              target.textContent = word.substring(0, --charIndex);
            } else {
              isDeleting = false;
              wordIndex = (wordIndex + 1) % words.length;
              delay = HOLD_AFTER_DELETE;
            }
          }
          setTimeout(typeEffect, delay);
        };
        typeEffect();
        log("Typewriter initialized");
      }, "Typewriter"),
    200,
  );

  // GRID HOVER EFFECT
  defer(
    () =>
      safe(() => {
        if (!FEATURES.grid) return;

        const grid = $("#stats-grid");
        const cards = $$(".card-spotlight");
        if (!grid || !cards.length) return;

        let rafId = null;
        grid.addEventListener(
          "mousemove",
          (e) => {
            if (rafId) return;
            rafId = requestAnimationFrame(() => {
              const gx = e.clientX,
                gy = e.clientY;
              cards.forEach((card) => {
                const rect = card.getBoundingClientRect();
                const x = Math.min(Math.max(gx - rect.left, 0), rect.width);
                const y = Math.min(Math.max(gy - rect.top, 0), rect.height);
                card.style.setProperty("--x", `${x}px`);
                card.style.setProperty("--y", `${y}px`);
                card.style.setProperty("--o", "1");
              });
              rafId = null;
            });
          },
          { passive: true },
        );

        grid.addEventListener(
          "mouseleave",
          () => {
            cards.forEach((c) => c.style.setProperty("--o", "0"));
          },
          { passive: true },
        );
        log("Grid hover enabled");
      }, "Grid"),
    300,
  );

  // COUNTERS (IntersectionObserver)
  defer(
    () =>
      safe(() => {
        if (!FEATURES.counters) return;

        const counters = $$(".card-spotlight span");
        if (!counters.length) return;

        const observer = new IntersectionObserver(
          (entries) => {
            entries.forEach((entry) => {
              if (!entry.isIntersecting) return;

              const span = entry.target;
              if (span.dataset.animated) return;
              span.dataset.animated = "true";

              const finalText = span.textContent.trim();
              // Keep the box exactly as it is during the effect: nothing moves, nothing disappears
              const box = span.getBoundingClientRect();
              span.style.display = "inline-block";
              span.style.minWidth = `${Math.ceil(box.width)}px`;
              span.style.minHeight = `${Math.ceil(box.height)}px`;
              span.style.whiteSpace = "nowrap";
              const done = () => {
                span.textContent = finalText;
              };

              const match = finalText.match(/^(\d+)(\D*)$/); // 593+ , 100% , 8
              if (match) {
                const target = parseInt(match[1], 10),
                  suffix = match[2] || "";
                const duration = 1600;
                const startTime = performance.now();
                span.textContent = "0" + suffix;
                const update = (time) => {
                  const progress = Math.min((time - startTime) / duration, 1);
                  const eased = 1 - Math.pow(1 - progress, 3);
                  span.textContent = Math.floor(eased * target) + suffix;
                  if (progress < 1) requestAnimationFrame(update);
                  else done();
                };
                requestAnimationFrame(update);
              } else {
                // letters resolve one by one; random characters are taken from the word itself, so the width
                // barely changes, and the box keeps its size anyway
                const pool = finalText.replace(/\s/g, "");
                let frame = 0;
                const scramble = () => {
                  span.textContent = finalText
                    .split("")
                    .map((char, i) => (i < frame || char === " " ? char : pool[Math.floor(Math.random() * pool.length)]))
                    .join("");
                  frame++;
                  if (frame <= finalText.length) setTimeout(scramble, 45);
                  else done();
                };
                scramble();
              }
            });
          },
          { threshold: 0.6, rootMargin: "50px" },
        );

        counters.forEach((span) => observer.observe(span));
        log("Counters initialized");
      }, "Counters"),
    400,
  );

  // CODE COPY BUTTONS
  defer(
    () =>
      safe(() => {
        if (!FEATURES.codeCopy) return;

        // One listener for every block: the button sits in the terminal bar of the block
        // (render-codeblock.html), nothing is recalculated while the page scrolls.
        const label = TESTI.copia;
        const done = TESTI.copiato;
        const failed = TESTI.errore;

        // Code blocks without the terminal bar (not from a code fence): a button inside the block itself
        $$("pre > code").forEach((codeBlock) => {
          if (codeBlock.closest(".code-window")) return;
          const pre = codeBlock.parentElement;
          if (!pre || pre.querySelector(".code-copy")) return;
          pre.classList.add("has-inline-copy");
          const button = document.createElement("button");
          button.type = "button";
          button.className = "code-copy code-copy--inline";
          button.textContent = label;
          pre.insertBefore(button, pre.firstChild);
        });

        document.addEventListener("click", async (event) => {
          const button = event.target.closest(".code-copy");
          if (!button) return;
          const scope = button.closest(".code-window") || button.closest("pre");
          const code = scope && scope.querySelector("pre code");
          if (!code) return;
          try {
            await navigator.clipboard.writeText(code.textContent.replace(/\n$/, ""));
            button.textContent = done;
            button.classList.add("is-done");
          } catch (e) {
            error("Copy failed:", e);
            button.textContent = failed;
          }
          setTimeout(() => {
            button.textContent = label;
            button.classList.remove("is-done");
          }, 1600);
        });
        log("Code copy initialized");
      }, "CodeCopy"),
    500,
  );

  // BACK TO TOP BUTTON
  defer(
    () =>
      safe(() => {
        if (!FEATURES.backToTop) return;

        const btn = $("#back-to-top");
        if (!btn) return;

        let ticking = false;
        const updateVisibility = () => {
          btn.classList.toggle("translate-y-70", window.scrollY <= 300);
          ticking = false;
        };

        window.addEventListener(
          "scroll",
          () => {
            if (!ticking) {
              requestAnimationFrame(updateVisibility);
              ticking = true;
            }
          },
          { passive: true },
        );

        btn.addEventListener("click", () =>
          window.scrollTo({ top: 0, behavior: "smooth" }),
        );
        updateVisibility();
        log("Back-to-top initialized");
      }, "BackToTop"),
    600,
  );

  // READING PROGRESS BAR
  defer(
    () =>
      safe(() => {
        if (!FEATURES.readingProgress) return;

        const progressBar = $("#reading-progress-bar");
        if (!progressBar) return;

        progressBar.style.transformOrigin = "left";
        progressBar.style.transform = "scaleX(0)";

        let ticking = false;
        const updateProgress = () => {
          const docHeight =
            document.documentElement.scrollHeight - window.innerHeight;
          if (docHeight > 0) {
            const progress = Math.min(window.scrollY / docHeight, 1);
            progressBar.style.transform = `scaleX(${progress})`;
          }
          ticking = false;
        };

        window.addEventListener(
          "scroll",
          () => {
            if (!ticking) {
              requestAnimationFrame(updateProgress);
              ticking = true;
            }
          },
          { passive: true },
        );

        updateProgress();
        log("Reading progress initialized");
      }, "ReadingProgress"),
    700,
  );

  // SIDEBAR TOGGLER
  defer(
    () =>
      safe(() => {
        if (!FEATURES.sideBar) return;

        const toggler = $(".sideBarToggler");
        const sideBar = $(".sideBar");
        if (!toggler || !sideBar) return;

        function openSidebar() {
          sideBar.classList.remove("translate-x-[100vw]");
          document.body.classList.add("overflow-hidden");
        }

        function closeSidebar() {
          sideBar.classList.add("translate-x-[100vw]");
          document.body.classList.remove("overflow-hidden");
        }

        toggler.addEventListener("click", () => {
          if (sideBar.classList.contains("translate-x-[100vw]")) {
            openSidebar();
          } else {
            closeSidebar();
          }
        });
        sideBar.addEventListener("click", () => closeSidebar());
        log("Sidebar initialized");
      }, "Sidebar"),
    800,
  );

  // SEARCH (lazy load Pagefind)
  // SEARCH (lazy load Pagefind)
  defer(
    () =>
      safe(() => {
        if (!FEATURES.search) return;

        const input = $("#search-input");
        const suggList = $("#search-suggestions");
        const previewRoot = $("#preview-root");
        if (!input || !suggList || !previewRoot) return;

        const preview = document.createElement("div");
        preview.className = "link-preview";
        preview.style.display = "none";
        previewRoot.appendChild(preview);

        let pagefind = null;
        let timer = null;
        let currentSearchTerm = "";

        const STATES = {
          loading: TESTI.ricerca_in_corso,
          empty: TESTI.ricerca_vuota,
          error: TESTI.ricerca_errore,
        };

        const showResults = () => (suggList.style.display = "block");
        const hideResults = () => {
          suggList.innerHTML = "";
          suggList.style.display = "none";
          preview.style.display = "none";
        };
        const setState = (state) => {
          showResults();
          suggList.innerHTML = `<li class="search-state" data-state="${state}">${STATES[state]}</li>`;
        };

        hideResults();

        // Calculate relevance score for a result
        const calculateRelevance = (data, term) => {
          let score = 0;
          const termLower = term.toLowerCase();
          const termWords = termLower.split(/\s+/).filter((w) => w.length > 1);

          // Title match (highest weight)
          const title = (data.meta?.title || data.url || "").toLowerCase();
          if (title.includes(termLower)) score += 100;

          // Check for word matches in title
          for (const word of termWords) {
            if (title.includes(word)) score += 50;
            if (title.startsWith(word)) score += 75; // Title starts with word
          }

          // Excerpt match (medium weight)
          const excerpt = (data.excerpt || "").toLowerCase();
          if (excerpt.includes(termLower)) score += 30;

          // Count occurrences in excerpt
          let lastIndex = -1;
          let count = 0;
          while (
            (lastIndex = excerpt.indexOf(termLower, lastIndex + 1)) !== -1
          ) {
            count++;
          }
          score += count * 10;

          // Check for word matches in excerpt
          for (const word of termWords) {
            if (excerpt.includes(word)) score += 15;

            // Count word occurrences
            let wordCount = 0;
            let wordIndex = -1;
            while ((wordIndex = excerpt.indexOf(word, wordIndex + 1)) !== -1) {
              wordCount++;
            }
            score += wordCount * 5;
          }

          // URL match (lower weight)
          const url = (data.url || "").toLowerCase();
          if (url.includes(termLower)) score += 20;

          // Proximity bonus: if term appears early in the content
          const firstIndex = excerpt.indexOf(termLower);
          if (firstIndex !== -1) {
            // Bonus for early appearance (up to 25 points)
            score += Math.max(0, 25 - Math.floor(firstIndex / 50));
          }

          return score;
        };

        // Highlight matching terms in text
        const highlightMatches = (text, term) => {
          if (!text || !term) return text;

          const terms = term.split(/\s+/).filter((w) => w.length > 1);
          let highlighted = text;

          for (const word of terms) {
            const escaped = word.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
            const regex = new RegExp(`(${escaped})`, "gi");
            highlighted = highlighted.replace(regex, "<mark>$1</mark>");
          }

          return highlighted;
        };

        // Get best excerpt with context around the matched term
        const getContextualExcerpt = (data, term) => {
          const excerpt = data.excerpt || "";
          const termLower = term.toLowerCase();
          const excerptLower = excerpt.toLowerCase();

          const termIndex = excerptLower.indexOf(termLower);
          if (termIndex === -1) return excerpt;

          // Get 50 chars before and after the match
          const start = Math.max(0, termIndex - 50);
          const end = Math.min(excerpt.length, termIndex + term.length + 50);

          let context = excerpt.substring(start, end);

          // Add ellipsis if we truncated
          if (start > 0) context = "…" + context;
          if (end < excerpt.length) context = context + "…";

          return highlightMatches(context, term);
        };

        // Lazy load Pagefind on first interaction
        let pagefindLoaded = false;
        const initPagefind = async () => {
          if (pagefindLoaded) return;
          pagefindLoaded = true;

          try {
            pagefind = await import("/pagefind/pagefind.js");
            await pagefind.options({
              baseUrl: "/",
              bundlePath: "/pagefind/",
              excerptLength: 25,
              highlightParam: "highlight",
            });
            pagefind.init();
            log("Pagefind loaded");
          } catch (e) {
            error("Pagefind init failed:", e);
          }
        };

        input.addEventListener("focus", initPagefind, {
          once: true,
          passive: true,
        });
        // Get the search ready while the page is idle, so the first letter typed does not wait for it
        (window.requestIdleCallback || ((fn) => setTimeout(fn, 1500)))(() => initPagefind());

        input.addEventListener("input", (e) => {
          clearTimeout(timer);
          const term = e.target.value.trim();
          currentSearchTerm = term;

          if (!term) {
            hideResults();
            return;
          }

          setState("loading");
          // start downloading the index pieces for this term while the debounce waits
          if (pagefind && pagefind.preload) pagefind.preload(term);

          timer = setTimeout(async () => {
            if (!pagefind) {
              await initPagefind();
              if (!pagefind) {
                setState("error");
                return;
              }
            }

            try {
              const res = await pagefind.search(term);
              if (term !== currentSearchTerm) return; // the user kept typing: a newer search will answer

              if (!res.results.length) {
                setState("empty");
                return;
              }

              // Only the best results (Pagefind's order), loaded together: loading every match one after the
              // other made the search slow on common words
              const loaded = await Promise.all(
                res.results.slice(0, 10).map((hit) => hit.data().catch(() => null)),
              );
              if (term !== currentSearchTerm) return;

              // Process the results with relevance scoring
              const scoredResults = [];

              for (const data of loaded) {
                if (!data) continue;
                try {
                  const score = calculateRelevance(data, term);

                  scoredResults.push({
                    url: data.url,
                    title: data.meta?.title || data.url,
                    excerpt: data.excerpt || "",
                    contextualExcerpt: getContextualExcerpt(data, term),
                    score: score,
                    data: data,
                  });
                } catch (e) {
                  warn("Result processing failed:", e);
                }
              }

              // Sort by relevance score (highest first)
              scoredResults.sort((a, b) => b.score - a.score);

              // Deduplicate by URL, keeping the highest scoring version
              const uniqueResults = new Map();
              for (const result of scoredResults) {
                if (
                  !uniqueResults.has(result.url) ||
                  result.score > uniqueResults.get(result.url).score
                ) {
                  uniqueResults.set(result.url, result);
                }
              }

              if (uniqueResults.size === 0) {
                setState("empty");
                return;
              }

              suggList.innerHTML = "";
              showResults();

              const fragment = document.createDocumentFragment();

              // Convert Map to array, sort by score again (in case we kept lower scores), and limit
              const results = Array.from(uniqueResults.values())
                .sort((a, b) => b.score - a.score)
                .slice(0, 5);

              for (const result of results) {
                const li = document.createElement("li");

                // Use contextual excerpt with highlighting
                const displayExcerpt =
                  result.contextualExcerpt || result.excerpt;

                li.innerHTML = `
                  <a href="${result.url}">
                    <strong>${highlightMatches(
                      result.title,
                      currentSearchTerm,
                    )}</strong>
                    <p>${displayExcerpt}</p>
                  </a>
                `;
                fragment.appendChild(li);
              }

              suggList.appendChild(fragment);
            } catch (e) {
              error("Search failed:", e);
              setState("error");
            }
          }, 150);
        });

        suggList.addEventListener(
          "mouseover",
          (e) => {
            const item = e.target.closest("li");
            if (!item || item.classList.contains("search-state")) return;

            const a = item.querySelector("a");
            if (!a) return;

            const title =
              a.querySelector("strong")?.innerHTML.replace(/<\/?mark>/g, "") || "";
            const desc =
              a.querySelector("p")?.innerHTML.replace(/<\/?mark>/g, "") || "";

            preview.innerHTML = `<h4>${title}</h4><p>${desc}</p><small>${a.href}</small>`;
            preview.style.display = "block";
            preview.style.left = `${e.pageX + 12}px`;
            preview.style.top = `${e.pageY + 6}px`;
          },
          { passive: true },
        );

        log("Search initialized");
      }, "Search"),
    900,
  );

  // FILTERS
  defer(
    () =>
      safe(() => {
        if (!FEATURES.filters) return;

        const catSelect = $("#filter-category");
        const subSelect = $("#filter-subcategory");
        const clearButtons = $$(".clear-filters");
        let posts = [...$$(".post-item")];
        const mapEl = $("#categorySubcategoryMap");
        const noRes = $("#noResults");
        const groups = $$(".category-group");

        if (!catSelect || !subSelect || !mapEl || !posts.length) return;

        let map = {};
        try {
          map = JSON.parse(mapEl.textContent);
        } catch (e) {
          return error("Invalid map JSON", e);
        }

        // Detect if we're on a category page by checking the URL path
        const currentPath = window.location.pathname;
        const categoryPageMatch = currentPath.match(
          /^\/categori(?:e|es)\/([^\/]+)(?:\/page\/\d+)?\/?$/,
        );
        const isCategoryPage = !!categoryPageMatch;
        const currentCategory = categoryPageMatch
          ? categoryPageMatch[1].toLowerCase()
          : null;

        const normalize = (raw = "") =>
          raw
            .split(",")
            .map((v) => v.trim().toLowerCase())
            .filter(Boolean);

        const applyFilters = () => {
          const selectedCat = catSelect.value.toLowerCase();
          const selectedSub = subSelect.value.toLowerCase();
          let visibleCount = 0;

          posts.forEach((post) => {
            const cats = normalize(post.dataset.categories);
            const subs = normalize(post.dataset.tags);
            let show = true;

            if (selectedCat !== "all" && !cats.includes(selectedCat))
              show = false;
            if (
              !subSelect.disabled &&
              selectedSub !== "all" &&
              !subs.includes(selectedSub)
            )
              show = false;

            post.style.display = show ? "" : "none";
            if (show) visibleCount++;
          });

          if (groups.length) {
            groups.forEach((group) => {
              const hasVisible = group.querySelector(
                ".post-item:not([style*='display: none'])",
              );
              group.style.display = hasVisible ? "" : "none";
            });
          }

          noRes?.classList.toggle("hidden", visibleCount > 0);
        };

        // A category is divided into numbered pages: a filter must look at all its articles, not only at the ones of
        // this page. The other pages are read once, when a filter is chosen; without a filter the page is as served.
        const pager = $("#paginazione");
        const list = $("#elencoArticoli");
        const own = new Set(posts);
        let others = null;
        const loadOtherPages = () => {
          others ??= Promise.all(
            [...pager.querySelectorAll("a[data-pagina]")].map(async (a) => {
              const res = await fetch(a.href);
              if (!res.ok) throw new Error(`${a.href}: ${res.status}`);
              const html = new DOMParser().parseFromString(
                await res.text(),
                "text/html",
              );
              return [...html.querySelectorAll("#elencoArticoli > .post-item")];
            }),
          ).then((pages) => {
            pages.flat().forEach((post) => {
              post.classList.add("is-visible");
              list.appendChild(document.adoptNode(post));
              posts.push(post);
            });
          });
          return others;
        };
        const filterDivided = async () => {
          if (!pager || !list) return applyFilters();
          const filtering = !subSelect.disabled && subSelect.value !== "all";
          if (filtering) {
            try {
              await loadOtherPages();
            } catch (e) {
              others = null;
              error("Other pages of the list not loaded", e);
              return applyFilters();
            }
          }
          pager.style.display = filtering ? "none" : "";
          applyFilters();
          if (!filtering) {
            posts.forEach((post) => {
              if (!own.has(post)) post.style.display = "none";
            });
          }
        };

        const populateSubcategories = (category) => {
          subSelect.innerHTML = `<option value="all">${TESTI.tutte}</option>`;
          (map[category] || []).forEach((sc) => {
            const opt = document.createElement("option");
            opt.value = sc.value.toLowerCase();
            opt.textContent = sc.label;
            subSelect.appendChild(opt);
          });
          subSelect.disabled = false;
          subSelect.classList.remove("opacity-60", "cursor-not-allowed");
        };

        // Initialize category select based on URL
        const initializeCategorySelect = () => {
          if (isCategoryPage && currentCategory) {
            // Find the matching option
            const currentOption = Array.from(catSelect.options).find(
              (opt) => opt.value.toLowerCase() === currentCategory,
            );

            if (currentOption) {
              catSelect.innerHTML = "";

              // Add "all" option first
              const allOption = document.createElement("option");
              allOption.value = "all";
              allOption.textContent = TESTI.tutte;
              catSelect.appendChild(allOption);

              // Add current category option
              catSelect.appendChild(currentOption);

              // Set current category as selected
              catSelect.value = currentCategory;

              // Populate subcategories immediately
              populateSubcategories(currentCategory);
            }
          }
        };

        catSelect.addEventListener("change", () => {
          const value = catSelect.value.toLowerCase();
          if (value === "all") {
            subSelect.disabled = true;
            subSelect.innerHTML = `<option>${TESTI.seleziona_categoria}</option>`;
            subSelect.classList.add("opacity-60", "cursor-not-allowed");
          } else {
            populateSubcategories(value);
          }
          filterDivided();
        });

        subSelect.addEventListener("change", filterDivided);

        clearButtons.forEach((btn) =>
          btn.addEventListener("click", () => {
            if (isCategoryPage && currentCategory) {
              // On category page: reset to current category
              catSelect.value = currentCategory;
              populateSubcategories(currentCategory);
              subSelect.value = "all";
            } else {
              // On other pages: reset to "all"
              catSelect.value = "all";
              subSelect.disabled = true;
              subSelect.innerHTML = `<option>${TESTI.seleziona_categoria}</option>`;
              subSelect.classList.add("opacity-60", "cursor-not-allowed");
            }
            filterDivided();
          }),
        );

        // Initialize and apply filters
        initializeCategorySelect();
        // /categorie/<name>/#sotto=<subcategory> opens the list already filtered (links of /categorie/)
        const wanted = new URLSearchParams(location.hash.slice(1)).get("sotto");
        if (
          wanted &&
          [...subSelect.options].some((opt) => opt.value === wanted)
        ) {
          subSelect.value = wanted;
        }
        filterDivided();
        log("Filters initialized");
      }, "Filters"),
    1000,
  );

  // REDUCED MOTION: pause autoplay videos for users who prefer reduced motion
  defer(
    () =>
      safe(() => {
        if (!window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;

        document.querySelectorAll("video[autoplay]").forEach((video) => {
          video.pause();
          video.removeAttribute("autoplay");
          // Show the poster frame by seeking to first frame
          video.currentTime = 0;
        });

        log("Reduced motion: autoplay videos paused");
      }, "ReducedMotion"),
    50,
  );

  // SWIPER (only if library loaded)
  defer(
    () =>
      safe(() => {
        if (!FEATURES.swiper || typeof Swiper === "undefined") return;

        const heroImgSwiper = new Swiper(".heroImgSwiper", {
          loop: true,
          spaceBetween: 10,
          pagination: { el: ".hero-swiper-pagination", clickable: true },
          breakpoints: {
            1024: {
              allowTouchMove: false,
              noSwiping: true,
              pagination: { clickable: false },
            },
          },
        });

        let heroTextSwiper = new Swiper(".heroTextSwiper", {
          loop: true,
          spaceBetween: 10,
          noSwiping: true,
          allowTouchMove: false,
          breakpoints: {
            1024: {
              direction: "vertical",
              slidesPerView: 3,
              allowTouchMove: true,
              noSwiping: false,
            },
          },
        });

        const AUTOPLAY_DELAY = 5000;
        let desktopAutoPlayInterval = null;

        const clearDesktopAutoplay = () => {
          if (desktopAutoPlayInterval) {
            clearInterval(desktopAutoPlayInterval);
            desktopAutoPlayInterval = null;
          }
        };

        const setActiveSlide = (slides, index) => {
          slides.forEach((s) => s.classList.remove("swiper-slide-active"));
          slides[index].classList.add("swiper-slide-active");
          heroImgSwiper.slideToLoop(index);
        };

        const setupDesktopHoverSync = () => {
          // the other carousel must let go of this one first, or it keeps calling it after the end
          heroImgSwiper.controller.control = undefined;
          heroTextSwiper.destroy();
          clearDesktopAutoplay();
          const slides = $$(".heroTextSwiper .swiper-slide");
          if (!slides.length) return;
          setActiveSlide(slides, 0);
          slides.forEach((slide, i) =>
            slide.addEventListener(
              "mouseenter",
              () => setActiveSlide(slides, i),
              { passive: true },
            ),
          );
          let idx = 0;
          desktopAutoPlayInterval = setInterval(() => {
            idx = (idx + 1) % slides.length;
            setActiveSlide(slides, idx);
          }, AUTOPLAY_DELAY);
        };

        const setupMobileSync = () => {
          clearDesktopAutoplay();
          if (heroTextSwiper.destroyed) return;
          heroImgSwiper.controller.control = heroTextSwiper;
        };

        const setupHoverSync = () => {
          window.innerWidth >= 1024
            ? setupDesktopHoverSync()
            : setupMobileSync();
        };

        window.addEventListener("resize", setupHoverSync, { passive: true });
        setupHoverSync();

        new Swiper(".articleSwiper", {
          loop: true,
          slidesPerView: 2,
          spaceBetween: 20,
          autoplay: true,
          navigation: { prevEl: ".prev-article", nextEl: ".next-article" },
          breakpoints: { 1024: { slidesPerView: 4, autoplay: false } },
        });

        // Category swipers (e.g. .web-hackingSwiper, .windowsSwiper)
        // These are generated dynamically in articoli/list.html with unique class names
        const initCategorySwipers = () => {
          const swiperEls = document.querySelectorAll(
            '[class*="Swiper"]:not(.heroImgSwiper):not(.heroTextSwiper):not(.articleSwiper)'
          );
          swiperEls.forEach((el) => {
            // Extract the category key from the class name (e.g. "web-hacking" from "web-hackingSwiper")
            const classes = el.className.split(/\s+/);
            const swiperClass = classes.find((c) => c.endsWith("Swiper"));
            if (!swiperClass) return;

            const categoryKey = swiperClass.replace("Swiper", "");
            const prevEl = document.querySelector(`.${categoryKey}-button-prev`);
            const nextEl = document.querySelector(`.${categoryKey}-button-next`);

            new Swiper(el, {
              slidesPerView: 2,
              spaceBetween: 20,
              loop: false,
              navigation: { prevEl, nextEl },
              breakpoints: { 1024: { slidesPerView: 5 } },
            });
          });
        };

        // Retry: Swiper may not be loaded yet if the script is deferred
        const retryInit = (fn, maxRetries = 10, delay = 200) => {
          let attempts = 0;
          const tryInit = () => {
            if (typeof Swiper !== "undefined") {
              fn();
            } else if (attempts < maxRetries) {
              attempts++;
              setTimeout(tryInit, delay);
            }
          };
          tryInit();
        };

        retryInit(initCategorySwipers);

        log("Swiper initialized");
      }, "Swiper"),
     1100,
  );

  // GLIGHTBOX (only if library loaded)
  defer(
    () =>
      safe(() => {
        if (!FEATURES.glightbox || typeof GLightbox === "undefined") return;

        const items = $$(".glightbox");
        if (!items.length) return;

        GLightbox({
          selector: ".glightbox",
          zoomable: true,
          draggable: true,
          touchNavigation: true,
          keyboardNavigation: true,
          closeButton: true,
          loop: false,
          openEffect: "zoom",
          closeEffect: "fade",
          slideEffect: "slide",
          moreLength: 0,
          download: true,
        });
        log("Lightbox initialized");
      }, "Lightbox"),
    1200,
  );

  // NEWSLETTER
  defer(
    () =>
      safe(() => {
        if (!FEATURES.newsletter) return;

        const form = $(".hn-form");
        if (!form) return;

        const emailInput = $("#newsletter-email");
        const button = form.querySelector("button");
        if (!emailInput || !button) return;

        form.addEventListener("submit", async (e) => {
          e.preventDefault();
          const email = emailInput.value.trim();
          if (!email) return;

          button.disabled = true;

          try {
            const res = await fetch("/.netlify/functions/subscribe", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              // "company" is the hidden honeypot field: empty for people, filled by bots.
              body: JSON.stringify({ email, company: form.elements.company?.value || "" }),
            });

            if (res.ok) {
              form.reset();
              notify(TESTI.newsletter_ok, "success");
            } else {
              notify(
                res.status === 400 ? TESTI.newsletter_email_errata : TESTI.newsletter_errore,
                "error",
              );
            }
          } catch (e) {
            error("Newsletter failed:", e);
            notify(TESTI.connessione_fallita, "error");
          } finally {
            button.disabled = false;
          }
        });
        log("Newsletter initialized");
      }, "Newsletter"),
    1300,
  );

  // TOAST NOTIFICATIONS
  defer(
    () =>
      safe(() => {
        const container = $("#toast-container");
        if (!container) return;

        window.showToast = (message, type = "success") => {
          const toast = document.createElement("div");
          toast.className = `toast toast-${type}`;
          toast.textContent = message;
          toast.setAttribute("role", "status");
          container.appendChild(toast);

          requestAnimationFrame(() => {
            toast.classList.add("show");
          });

          setTimeout(() => {
            toast.classList.remove("show");
            setTimeout(() => toast.remove(), 300);
          }, 2500);
        };

        log("Toast initialized");
      }, "Toast"),
    50,
  );

  // COPY BUTTONS (wallet addresses, etc.)
  defer(
    () =>
      safe(() => {
        const buttons = $$("[data-copy-target]");
        if (!buttons.length) return;

        buttons.forEach((btn) => {
          btn.addEventListener("click", () => {
            const targetId = btn.getAttribute("data-copy-target");
            const target = document.getElementById(targetId);
            if (!target) return;

            target.select();
            navigator.clipboard
              .writeText(target.value)
              .then(() => {
                notify(TESTI.copiato_negli_appunti, "success");
              })
              .catch((e) => {
                // Fails on insecure origins or when permission is denied —
                // the text stays selected so it can be copied manually.
                error("Clipboard copy failed:", e);
                notify(TESTI.copia_non_riuscita, "error");
              });
          });
        });

        log("Copy buttons initialized");
      }, "CopyButtons"),
    100,
  );

  // FAQ ACCORDION
  defer(
    () =>
      safe(() => {
        if (!FEATURES.faq) return;

        const toggles = $$("[id^='faq-toggle-']");
        if (!toggles.length) return;

        // Store FAQ state for efficient toggling
        const faqItems = Array.from(toggles)
          .map((toggle) => {
            const contentId = toggle.getAttribute("aria-controls");
            const content = contentId
              ? document.getElementById(contentId)
              : null;
            // Get the icon span: button > span (wrapper) > span (icon)
            const iconWrapper = toggle.querySelector("span");
            const icon = iconWrapper ? iconWrapper.querySelector("span") : null;

            return { toggle, content, icon };
          })
          .filter((item) => item.content && item.icon);

        if (!faqItems.length) {
          warn("FAQ items not found or missing elements");
          return;
        }

        const closeFAQ = (item) => {
          item.toggle.setAttribute("aria-expanded", "false");
          item.content.classList.add(
            "max-h-0",
            "opacity-0",
            "pointer-events-none",
          );
          item.content.classList.remove("max-h-50", "opacity-100");
          item.icon.textContent = "+";
        };

        const openFAQ = (item) => {
          item.toggle.setAttribute("aria-expanded", "true");
          item.content.classList.remove(
            "max-h-0",
            "opacity-0",
            "pointer-events-none",
          );
          item.content.classList.add("max-h-50", "opacity-100");
          item.icon.textContent = "-";
        };

        faqItems.forEach((item, index) => {
          item.toggle.addEventListener("click", () => {
            const isExpanded =
              item.toggle.getAttribute("aria-expanded") === "true";
            // Close all other FAQs (accordion behavior)
            faqItems.forEach((otherItem, otherIndex) => {
              if (
                otherIndex !== index &&
                otherItem.toggle.getAttribute("aria-expanded") === "true"
              ) {
                closeFAQ(otherItem);
              }
            });
            // Toggle current FAQ
            if (isExpanded) {
              closeFAQ(item);
            } else {
              openFAQ(item);
            }
          });
        });
        log(`FAQ accordion initialized (${faqItems.length} items)`);
      }, "FAQ"),
    1400,
  );
};

/* ===========================
INITIALIZATION SEQUENCE
=========================== */
if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", () => {
    initCritical();
    // Defer non-critical features until after first paint
    if (document.readyState === "complete") {
      initDeferred();
    } else {
      window.addEventListener("load", initDeferred, {
        once: true,
        passive: true,
      });
    }
  });
} else {
  // DOM already loaded
  initCritical();
  if (document.readyState === "complete") {
    initDeferred();
  } else {
    window.addEventListener("load", initDeferred, {
      once: true,
      passive: true,
    });
  }
}

// Cards that appear while scrolling: one IntersectionObserver for every .reveal element.
(() => {
  const items = document.querySelectorAll(".reveal");
  if (!items.length || !("IntersectionObserver" in window)) return;
  if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          observer.unobserve(entry.target);
        }
      }
    },
    // start the fade a little before the card reaches the screen, so nothing looks missing while scrolling
    { rootMargin: "0px 0px 25% 0px", threshold: 0 },
  );
  // cards already on screen are shown at once, the others when they enter; a card inside a carousel is always
  // shown (the carousel hides its off-screen slides, so the observer would never see them enter)
  items.forEach((item) => {
    if (item.closest(".swiper")) {
      item.classList.add("is-visible");
      return;
    }
    const box = item.getBoundingClientRect();
    if (box.top < window.innerHeight * 1.25 && box.bottom > 0) item.classList.add("is-visible");
    else observer.observe(item);
  });
  document.documentElement.classList.add("reveal-ready");
})();

// Background videos marked data-lazy-video: the file is requested only when the video is about to enter the screen
// (400 px before), so visitors who never scroll there do not download it. The poster shows until then.
(() => {
  const videos = document.querySelectorAll("video[data-lazy-video]");
  if (!videos.length) return;
  const start = (video) => {
    video.querySelectorAll("source[data-src]").forEach((source) => {
      source.src = source.dataset.src;
      source.removeAttribute("data-src");
    });
    video.load();
    const playing = video.play();
    if (playing && playing.catch) playing.catch(() => {});
  };
  if (!("IntersectionObserver" in window)) {
    videos.forEach(start);
    return;
  }
  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) {
          observer.unobserve(entry.target);
          start(entry.target);
        }
      }
    },
    { rootMargin: "400px 0px" },
  );
  videos.forEach((video) => observer.observe(video));
})();

