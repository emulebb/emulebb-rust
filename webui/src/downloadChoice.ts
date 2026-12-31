import { RestError } from "./api";

export class OperationCancelledError extends Error {
  constructor() {
    super("Operation cancelled");
    this.name = "OperationCancelledError";
  }
}

export async function createDownloadWithChoice<T>(
  create: (redownload: boolean) => Promise<T>, signal?: AbortSignal, item?: string
): Promise<T> {
  if (signal?.aborted) throw new OperationCancelledError();
  try {
    return await create(false);
  } catch (caught) {
    if (signal?.aborted) throw new OperationCancelledError();
    if (!(caught instanceof RestError) || caught.code !== "LOCAL_CONTENT_CHOICE_REQUIRED") throw caught;
    const prefix = item ? item + "\n\n" : "";
    if (!window.confirm(prefix + "This content is already recorded locally. Download again? Existing library files will be preserved.") || signal?.aborted) {
      throw new OperationCancelledError();
    }
    return create(true);
  }
}
