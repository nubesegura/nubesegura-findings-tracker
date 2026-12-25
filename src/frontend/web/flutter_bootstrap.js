{{flutter_js}}
{{flutter_build_config}}

// Fallback fonts are asked to this origin only: the site loads nothing from other origins.
_flutter.loader.load({
  config: {
    fontFallbackBaseUrl: "fallback-fonts/",
  },
});
