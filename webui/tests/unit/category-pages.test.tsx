import { fireEvent, render, screen, waitFor } from "@testing-library/preact";
import { expect, it, vi } from "vitest";

import { RestClient, type CursorPage, type Category } from "../../src/api";
import { readCategoryNames } from "../../src/categoryPages";
import { CategoriesView } from "../../src/views";

function page(names: string[], nextCursor: string | null = null): CursorPage<Category> {
  return {
    data: names.map((name) => ({ name, tempDir: null, destinationDir: null, comment: "" })),
    meta: { apiVersion: "v1", nextCursor, hasMore: nextCursor !== null }
  };
}

it("follows a short category page and retains only names in creation order", async () => {
  const client = new RestClient();
  const getPage = vi.spyOn(client, "getPage")
    .mockResolvedValueOnce(page(["Zeta"], "next +"))
    .mockResolvedValueOnce(page(["Alpha"]));
  const { signal } = new AbortController();

  await expect(readCategoryNames(client, signal)).resolves.toEqual(["Zeta", "Alpha"]);
  expect(getPage.mock.calls).toEqual([
    ["categories?limit=100", signal],
    ["categories?limit=100&cursor=next+%2B", signal]
  ]);
});

it.each([
  { fault: "an empty page", pages: [page([], "next")] },
  { fault: "a repeated cursor", pages: [page(["Zeta"], "next"), page(["Alpha"], "next")] },
  { fault: "a missing cursor", pages: [{ ...page(["Alpha"]), meta: { apiVersion: "v1", nextCursor: null, hasMore: true } }] }
])("rejects $fault when continuing category pages", async ({ pages }) => {
  const client = new RestClient();
  const getPage = vi.spyOn(client, "getPage");
  for (const result of pages) getPage.mockResolvedValueOnce(result);

  await expect(readCategoryNames(client, new AbortController().signal)).rejects.toThrow("Category pagination did not advance");
  expect(getPage).toHaveBeenCalledTimes(pages.length);
});

it("discards collected category names if the pass is cancelled", async () => {
  const client = new RestClient();
  const controller = new AbortController();
  const getPage = vi.spyOn(client, "getPage")
    .mockResolvedValueOnce(page(["Zeta"], "next"))
    .mockImplementationOnce(async () => {
      controller.abort();
      return page(["Alpha"]);
    });

  await expect(readCategoryNames(client, controller.signal)).rejects.toMatchObject({ name: "AbortError" });
  expect(getPage).toHaveBeenLastCalledWith("categories?limit=100&cursor=next", controller.signal);
});

it("renders only the current category page and refreshes it after a write", async () => {
  const client = new RestClient();
  const getPage = vi.spyOn(client, "getPage")
    .mockResolvedValueOnce(page(["Zeta"], "next"))
    .mockResolvedValueOnce(page(["Alpha"]))
    .mockResolvedValueOnce(page([]))
    .mockResolvedValueOnce(page(["Zeta"]));
  const remove = vi.spyOn(client, "delete").mockResolvedValue(undefined);
  const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);
  let generation = 0;
  const view = () => <CategoriesView client={client} run={run} refreshGeneration={generation} />;
  const run = async (operation: () => Promise<unknown>) => {
    await operation();
    generation += 1;
    rerender(view());
  };
  const { rerender } = render(view());

  try {
    await screen.findByText("Zeta");
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    await screen.findByText("Alpha");
    expect(screen.queryByText("Zeta")).not.toBeInTheDocument();
    fireEvent.click(screen.getByTitle("Delete"));
    await screen.findByText("No categories on this page.");
    expect(remove).toHaveBeenCalledWith("categories/Alpha");
    fireEvent.click(screen.getByRole("button", { name: "First page" }));
    await screen.findByText("Zeta");
    await waitFor(() => expect(getPage.mock.calls.map(([path]) => path)).toEqual([
      "categories?limit=100",
      "categories?limit=100&cursor=next",
      "categories?limit=100&cursor=next",
      "categories?limit=100"
    ]));
  } finally {
    confirm.mockRestore();
  }
});

it("creates a category with the exact native directory spelling", async () => {
  const client = new RestClient();
  vi.spyOn(client, "getPage").mockResolvedValue(page([]));
  const create = vi.spyOn(client, "post").mockResolvedValue(undefined);
  const run = async (operation: () => Promise<unknown>) => { await operation(); };
  render(<CategoriesView client={client} run={run} refreshGeneration={0} />);

  fireEvent.input(screen.getByPlaceholderText("Name"), { target: { value: "Videos" } });
  fireEvent.input(screen.getByPlaceholderText("Temporary directory"), { target: { value: "/media/work in progress " } });
  fireEvent.input(screen.getByPlaceholderText("Destination directory"), { target: { value: "C:\\Users\\Example User\\Movies" } });
  fireEvent.click(screen.getByRole("button", { name: "Add" }));
  await waitFor(() => expect(create).toHaveBeenCalledWith("categories", {
    name: "Videos", tempDir: "/media/work in progress ", destinationDir: "C:\\Users\\Example User\\Movies", comment: "",
  }));
});

it("keeps an active edit across refresh and patches only changed fields, including explicit path clears", async () => {
  const client = new RestClient();
  const initial = { name: "Videos", tempDir: "/tmp/first", destinationDir: "/data/movies", comment: "Previous comment" };
  const external = { ...initial, destinationDir: "/data/new movies " };
  const saved = { ...external, comment: "New comment" };
  const meta = page([]).meta;
  vi.spyOn(client, "getPage")
    .mockResolvedValueOnce({ data: [initial], meta })
    .mockResolvedValue({ data: [external], meta });
  const patch = vi.spyOn(client, "patch")
    .mockResolvedValueOnce(saved)
    .mockResolvedValueOnce({ ...saved, destinationDir: null, tempDir: "/tmp/new clips " });
  const run = async (operation: () => Promise<unknown>) => { await operation(); };
  const { rerender } = render(<CategoriesView client={client} run={run} refreshGeneration={0} />);

  const comment = await screen.findByRole("textbox", { name: "Comment for Videos" });
  const destination = screen.getByRole("textbox", { name: "Destination directory for Videos" });
  expect(screen.getByTitle("Save")).toBeDisabled();
  fireEvent.input(comment, { target: { value: "New comment" } });
  rerender(<CategoriesView client={client} run={run} refreshGeneration={1} />);
  await waitFor(() => expect(destination).toHaveValue(external.destinationDir));
  expect(comment).toHaveValue("New comment");
  fireEvent.click(screen.getByTitle("Save"));
  await waitFor(() => expect(screen.getByTitle("Save")).toBeDisabled());
  expect(patch).toHaveBeenNthCalledWith(1, "categories/Videos", { comment: "New comment" });
  expect(destination).toHaveValue(external.destinationDir);

  fireEvent.input(destination, { target: { value: "" } });
  fireEvent.input(screen.getByRole("textbox", { name: "Temporary directory for Videos" }), { target: { value: "/tmp/new clips " } });
  fireEvent.click(screen.getByTitle("Save"));
  await waitFor(() => expect(patch).toHaveBeenNthCalledWith(2, "categories/Videos", { destinationDir: null, tempDir: "/tmp/new clips " }));
});
