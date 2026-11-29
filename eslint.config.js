import js from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist/", "node_modules/", ".wrangler/", "src/generated/"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ["assets/**/*.js"],
    languageOptions: {
      sourceType: "script",
      globals: { document: "readonly", navigator: "readonly", getSelection: "readonly", setTimeout: "readonly" },
    },
  },
);
