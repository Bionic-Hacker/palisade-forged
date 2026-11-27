import { useCallback, useEffect, useState } from "react";
import { useSession } from "../auth/session";
import { ApiError, type Validator } from "../lib/api/client";

export type Resource<T> =
  | { state: "loading" }
  | { state: "ready"; data: T }
  | { state: "error"; message: string };

export function errorText(error: unknown): string {
  return error instanceof ApiError ? error.message : "Palisade Forged could not be reached.";
}

/** Loads one API resource as the signed-in user, with a reload for after changes. */
export function useResource<T>(path: string | null, validate: Validator<T>): [Resource<T>, () => void] {
  const session = useSession();
  const [resource, setResource] = useState<Resource<T>>({ state: "loading" });
  const [version, setVersion] = useState(0);
  const reload = useCallback(() => setVersion((v) => v + 1), []);
  useEffect(() => {
    if (path === null) return;
    let live = true;
    session
      .call(path, validate)
      .then((data) => live && setResource({ state: "ready", data }))
      .catch((error: unknown) => live && setResource({ state: "error", message: errorText(error) }));
    return () => {
      live = false;
    };
    // `session.call` is stable for the session; the validator is a module constant.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, version]);
  return [resource, reload];
}
