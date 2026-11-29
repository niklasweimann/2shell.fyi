/** Site-wide settings shared by the build script and the worker. */
export const SITE = {
  /** Apex domain. Software pages live on `<slug>.<baseDomain>`. */
  baseDomain: "2shell.fyi",
  name: "2shell.fyi",
  tagline: "Plain facts about *2Shell vulnerabilities",
  /** Public repository; used for "contribute" links. Adjust after creating the repo. */
  repoUrl: "https://github.com/niklasweimann/2shell.fyi",
} as const;
