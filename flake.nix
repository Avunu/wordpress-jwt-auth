{
  description = "WordPress JWT Auth plugin — dev environment";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    composition-c4.url = "github:fossar/composition-c4";
    git-hooks.url = "github:cachix/git-hooks.nix";
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
      composition-c4,
      git-hooks,
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ composition-c4.overlays.default ];
        };
        inherit (pkgs) lib stdenvNoCC;

        php = pkgs.php84.buildEnv {
          extensions = (
            { enabled, all }:
            enabled
            ++ (with all; [
              curl
              mbstring
              openssl
              tokenizer
              fileinfo
            ])
          );
          # PHPStan parses the full WordPress stubs; the 128M default is not enough.
          extraConfig = ''
            memory_limit = 2G
          '';
        };

        nodejs = pkgs.nodejs_22;

        composerData = builtins.fromJSON (builtins.readFile ./composer.json);

        pname = "jwt-auth";
        version = composerData.version;
        src = self;

        # -------------------------------------------------------------- #
        # PHP / Composer vendor dependencies                               #
        # c4.fetchComposerDeps reads composer.lock per-package via        #
        # builtins.fetchGit — no hash needed.                             #
        # -------------------------------------------------------------- #
        composerDeps = pkgs.c4.fetchComposerDeps {
          inherit src;
        };

        # -------------------------------------------------------------- #
        # PHPStan's inputs (WordPress / WooCommerce stubs and the         #
        # phpstan-wordpress extension). Their own Composer project: the   #
        # plugin's composer.json is published to Packagist, and the       #
        # `replace` of phpstan/phpstan they need would leak into every    #
        # site that installs the plugin.                                  #
        # -------------------------------------------------------------- #
        phpstanTools = stdenvNoCC.mkDerivation {
          pname = "${pname}-phpstan-tools";
          inherit version;
          src = ./tests/tools;

          composerDeps = pkgs.c4.fetchComposerDeps {
            lockFile = ./tests/tools/composer.lock;
          };

          nativeBuildInputs = [
            php
            php.packages.composer
            pkgs.c4.composerSetupHook
          ];

          buildPhase = ''
            runHook preBuild
            composer --no-ansi install --no-interaction
            runHook postBuild
          '';

          installPhase = ''
            runHook preInstall
            mkdir -p $out
            cp -rL vendor $out/
            runHook postInstall
          '';
        };

        # -------------------------------------------------------------- #
        # Browser asset dependencies                                     #
        # importNpmLock reads package-lock.json directly, so there is no #
        # npmDepsHash to bump by hand on every dependency change.        #
        #                                                                #
        # This must be `importNpmLock`, not its sibling `buildNodeModules`. #
        # npmConfigHook copies $npmDeps/package-lock.json over the source #
        # one and then runs `npm install` with offline=true, so the lock  #
        # it is handed has to be the rewritten copy whose every `resolved` #
        # is a file:/nix/store path. buildNodeModules emits a ready-built  #
        # node_modules alongside the *original* lockfile, so feeding it to #
        # the hook restores registry.npmjs.org URLs and the install dies   #
        # with ENOTCACHED on whichever tarball npm asks for first.         #
        # -------------------------------------------------------------- #
        npmDeps = pkgs.importNpmLock.importNpmLock {
          npmRoot = ./.;
        };

        # ---------------------------------------------------------------- #
        # Final plugin assembly                                            #
        # ---------------------------------------------------------------- #
        pluginPackage = stdenvNoCC.mkDerivation {
          inherit
            pname
            version
            src
            composerDeps
            npmDeps
            ;

          nativeBuildInputs = [
            php
            php.packages.composer
            pkgs.c4.composerSetupHook
            nodejs
            pkgs.importNpmLock.npmConfigHook
          ];

          buildPhase = ''
            runHook preBuild
            composer --no-ansi install --no-dev --no-interaction --optimize-autoloader
            # Emits build/woo-login.js + build/woo-login.asset.php, which the installPhase copies.
            npm run build
            runHook postBuild
          '';

          installPhase = ''
            runHook preInstall

            pluginDir="$out/share/wordpress/plugins/jwt-auth"
            mkdir -p "$pluginDir"

            cp jwt-auth.php README.md LICENSE "$pluginDir/"
            # -L dereferences: composition-c4 installs vendor/ as symlinks into the
            # Nix store; the distributable plugin must contain real, self-contained files.
            # `build` is the compiled browser asset; `assets/` now holds only TypeScript
            # sources, which have no business in the distributable. `templates` is the
            # WooCommerce override set JWT_AUTH_EXCLUSIVE substitutes — omit it and
            # ExclusiveLogin::wooTemplate() falls back to WooCommerce's password forms.
            cp -rL src vendor build templates "$pluginDir/"

            # Stamp the WordPress plugin header version from composer.json, which is the
            # single source of truth (Release Please bumps it). WordPress and the update
            # checker read this header to detect new versions.
            sed -i -E "s|^([[:space:]]*\* Version:[[:space:]]*).*|\1${version}|" "$pluginDir/jwt-auth.php"

            runHook postInstall
          '';

          meta = {
            description = composerData.description;
            license = lib.licenses.mit;
            platforms = lib.platforms.all;
          };
        };

        # ------------------------------------------------------------------ #
        # git-hooks.nix — local pre-push quality gates. PHPStan (PHP) and the #
        # worker's oxfmt/oxlint/tsc gate need composer vendor / node_modules, #
        # which are absent from the read-only `nix flake check` sandbox, so   #
        # both run at the `pre-push` stage: installed locally by the devShell #
        # shellHook, skipped by the sandboxed flake check. CI covers the same #
        # ground via checks.phpstan and the worker's Check workflow.          #
        # ------------------------------------------------------------------ #
        preCommitCheck = git-hooks.lib.${system}.run {
          src = self;
          hooks = {
            phpstan = {
              enable = true;
              name = "phpstan (level 8, WordPress-aware)";
              # The built-in hook defaults to the removed php84Packages.phpstan; pin the
              # current top-level package. We run it via composer so it uses the project's
              # phpstan.neon.dist and the vendored phpstan-wordpress extension.
              package = pkgs.phpstan;
              entry = "composer phpstan";
              files = "\\.php$";
              pass_filenames = false;
              stages = [ "pre-push" ];
            };
            worker-check = {
              enable = true;
              name = "worker checks (oxfmt + oxlint + tsc)";
              entry = "${nodejs}/bin/npm --prefix worker run check";
              files = "^worker/.*\\.(ts|json|jsonc)$";
              pass_filenames = false;
              stages = [ "pre-push" ];
            };
            assets-check = {
              enable = true;
              name = "browser asset checks (oxfmt + oxlint + tsc)";
              entry = "${nodejs}/bin/npm run check";
              files = "^(assets|types|tests/dom)/.*\\.ts$|^(rolldown|vitest)\\.config\\.ts$";
              pass_filenames = false;
              stages = [ "pre-push" ];
            };
          };
        };
      in
      {
        devShells.default = pkgs.mkShell {
          inherit (preCommitCheck) shellHook;
          packages = [
            php
            php.packages.composer
            pkgs.phpstan
            nodejs
          ]
          ++ preCommitCheck.enabledPackages;
        };

        # ------------------------------------------------------------------ #
        # nix flake check — PHPStan type checking (level 8, WordPress-aware). #
        # Runs offline: phpstanTools holds the WordPress / WooCommerce stubs  #
        # and phpstan-wordpress from tests/tools/composer.lock. The PHPStan   #
        # binary comes from nixpkgs: Packagist ships phpstan/phpstan dist-only#
        # (phar), which composition-c4 cannot fetch, so                       #
        # tests/tools/composer.json `replace`s it and nix provides it.        #
        # ------------------------------------------------------------------ #
        checks.phpstan = stdenvNoCC.mkDerivation {
          name = "${pname}-phpstan-${version}";
          inherit src composerDeps;

          nativeBuildInputs = [
            php
            php.packages.composer
            pkgs.phpstan
            pkgs.c4.composerSetupHook
          ];

          buildPhase = ''
            runHook preBuild
            composer --no-ansi install --no-interaction
            cp -rL ${phpstanTools}/vendor tests/tools/vendor
            # --autoload-file loads the WordPress extension's rule classes
            # before PHPStan builds its container.
            phpstan analyse --no-progress --no-ansi --memory-limit=2G \
              --autoload-file=tests/tools/vendor/autoload.php
            runHook postBuild
          '';

          installPhase = "touch $out";
        };

        # ------------------------------------------------------------------ #
        # nix flake check — the plugin's PHPUnit suite. Offline for the same  #
        # reason as phpstan above: composerDeps carries phpunit and its       #
        # dependencies from composer.lock, so no network is needed. The tests #
        # generate real RSA keys, hence the openssl extension in `php`.       #
        # ------------------------------------------------------------------ #
        checks.phpunit = stdenvNoCC.mkDerivation {
          name = "${pname}-phpunit-${version}";
          inherit src composerDeps;

          nativeBuildInputs = [
            php
            php.packages.composer
            pkgs.c4.composerSetupHook
          ];

          buildPhase = ''
            runHook preBuild
            composer --no-ansi install --no-interaction
            php vendor/bin/phpunit --no-coverage --colors=never
            runHook postBuild
          '';

          installPhase = "touch $out";
        };

        # nix flake check also validates the git-hooks config (sandbox-safe hooks
        # only; the pre-push phpstan/worker hooks are skipped here).
        checks.pre-commit = preCommitCheck;

        packages = {
          default = pluginPackage;

          # ---------------------------------------------------------------- #
          # Deterministic, ready-to-install zip (top-level jwt-auth/).       #
          # nix build .#zip -> result/jwt-auth.zip                          #
          # ---------------------------------------------------------------- #
          zip = stdenvNoCC.mkDerivation {
            name = "jwt-auth-zip-${version}";
            nativeBuildInputs = [ pkgs.zip ];
            buildCommand = ''
              mkdir -p tmp/jwt-auth
              cp -r ${pluginPackage}/share/wordpress/plugins/jwt-auth/. tmp/jwt-auth/
              chmod -R u+w tmp
              mkdir -p "$out"
              (cd tmp && zip -r -X "$out/jwt-auth.zip" jwt-auth)
            '';
          };
        };
      }
    );
}
