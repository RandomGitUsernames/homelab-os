import { activateLang } from "./index.ts";

/** Loads the English texts. Must finish before the app modules are imported. */
export async function bootLang(): Promise<void> {
  try {
    const [{ EN }, { SERVER_EN }, { createServerTranslator }] = await Promise.all([
      import("./en.ts"),
      import("./server-en.ts"),
      import("./server.ts"),
    ]);
    activateLang("en", EN, createServerTranslator(SERVER_EN));
    document.documentElement.lang = "en";
    document.querySelector('link[rel="manifest"]')?.setAttribute("href", "/manifest-en.json");
  } catch (err) {
    // The console must stay usable without its dictionary.
    console.warn("[i18n] English texts failed to load:", err);
  }
}
