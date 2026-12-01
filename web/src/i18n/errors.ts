import type { TFunction } from "i18next";

import type { UITranslate } from "./use-ui-translation";

export function localizedError(error: unknown, translate: TFunction): string {
  if (typeof error === "string") return translate(error, { defaultValue: error });
  if (error instanceof Error) {
    const { code, params } = error as Error & { code?: string; params?: Record<string, unknown> };
    return code ? translate(`error.${code}`, { ...params, defaultValue: error.message }) : error.message;
  }
  return translate("auth.backendUnavailable");
}

// Same contract as localizedError for components built on useUITranslation's
// `ui`/`liveUI` (which are plain (key, values) => string translators).
export function localizedErrorUI(error: unknown, translate: UITranslate): string {
  if (typeof error === "string") return translate(error, { defaultValue: error });
  if (error instanceof Error) {
    const { code, params } = error as Error & { code?: string; params?: Record<string, unknown> };
    return code ? translate(`error.${code}`, { ...params, defaultValue: error.message }) : error.message;
  }
  return translate("auth.backendUnavailable");
}
