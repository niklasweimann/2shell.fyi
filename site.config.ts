/** Site-wide settings shared by the build script and the worker. */
export const SITE = {
  /** Apex domain. Software pages live on `<slug>.<baseDomain>`. */
  baseDomain: "2shell.fyi",
  name: "2shell.fyi",
  tagline: "Plain facts about *2Shell vulnerabilities",
  /** Public repository; used for "contribute" links. Adjust after creating the repo. */
  repoUrl: "https://github.com/niklasweimann/2shell.fyi",
  /**
   * Impressum (§ 5 DDG) and privacy policy. Both live on the operator's personal site and state that they also
   * cover 2shell.fyi and all its subdomains. Linked from the footer of every page. The privacy link points to the
   * English version (the site is in English); it links to the German Datenschutzerklärung.
   */
  imprintUrl: "https://weimann.io/impressum",
  privacyUrl: "https://weimann.io/privacy",
} as const;
