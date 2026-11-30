/* Configuración visual de IA: probar conexión y poblar modelos (D-19).
 * Sin dependencias ni innerHTML: todo lo que llega del proveedor se pinta con
 * textContent. La API key solo viaja al panel en el POST de prueba/guardado.
 */
(function () {
  "use strict";

  var form = document.getElementById("llm-config-form");
  if (!form) return;
  var provider = document.getElementById("llm-provider");
  var baseUrl = document.getElementById("llm-base-url");
  var apiKey = document.getElementById("llm-api-key");
  var model = document.getElementById("llm-model");
  var modelSelect = document.getElementById("llm-model-select");
  var preset = document.getElementById("llm-preset");
  var testBtn = document.getElementById("llm-test");
  var status = document.getElementById("llm-status");
  var csrfInput = form.querySelector('input[name="csrf"]');
  var csrf = csrfInput ? csrfInput.value : "";
  var lastProvider = provider.value;

  function setStatus(text, kind) {
    status.textContent = text;
    status.className = "form-status" + (kind ? " " + kind : "");
  }

  function defaultsFor(value) {
    for (var i = 0; i < provider.options.length; i += 1) {
      var option = provider.options[i];
      if (option.value === value) {
        return {
          endpoint: option.getAttribute("data-default-endpoint") || "",
          model: option.getAttribute("data-default-model") || ""
        };
      }
    }
    return { endpoint: "", model: "" };
  }

  function resetModels(placeholder) {
    modelSelect.replaceChildren();
    var option = document.createElement("option");
    option.value = "";
    option.textContent = placeholder || "— prueba la conexión —";
    modelSelect.appendChild(option);
  }

  function applyProviderDefaults(next) {
    var previous = defaultsFor(lastProvider);
    var current = defaultsFor(next);
    if (!baseUrl.value || baseUrl.value === previous.endpoint) {
      baseUrl.value = current.endpoint;
    }
    if (!model.value || model.value === previous.model) {
      model.value = current.model;
    }
    lastProvider = next;
    resetModels();
  }

  provider.addEventListener("change", function () {
    applyProviderDefaults(provider.value);
    setStatus("Proveedor cambiado: pulsa «Probar conexión y buscar modelos».", "");
  });

  if (preset) {
    preset.addEventListener("change", function () {
      var option = preset.options[preset.selectedIndex];
      if (!option || !option.value) return;
      provider.value = option.getAttribute("data-provider") || provider.value;
      baseUrl.value = option.getAttribute("data-endpoint") || "";
      model.value = option.getAttribute("data-model") || "";
      lastProvider = provider.value;
      resetModels();
      setStatus("Preset aplicado: pulsa «Probar conexión y buscar modelos».", "");
    });
  }

  modelSelect.addEventListener("change", function () {
    if (modelSelect.value) model.value = modelSelect.value;
  });

  testBtn.addEventListener("click", function () {
    var original = testBtn.textContent;
    testBtn.disabled = true;
    testBtn.classList.add("is-loading");
    testBtn.textContent = "probando…";
    setStatus("Consultando el endpoint de modelos…", "");
    var payload = new URLSearchParams();
    payload.set("provider", provider.value);
    payload.set("base_url", baseUrl.value);
    payload.set("api_key", apiKey.value);

    fetch(form.getAttribute("data-test-url"), {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "X-CSRF": csrf,
        "Accept": "application/json",
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: payload.toString()
    })
      .then(function (response) {
        return response.json().catch(function () {
          return { ok: false, error: "El panel devolvió una respuesta no válida." };
        }).then(function (data) {
          return { response: response, data: data };
        });
      })
      .then(function (result) {
        var data = result.data;
        if (!result.response.ok || !data.ok) {
          setStatus(data.error || "No se pudo probar la conexión.", "error");
          return;
        }
        resetModels("— elige un modelo —");
        var models = Array.isArray(data.models) ? data.models : [];
        models.forEach(function (id) {
          var option = document.createElement("option");
          option.value = id;
          option.textContent = id;
          modelSelect.appendChild(option);
        });
        if (!model.value && models.length) {
          model.value = models[0];
          modelSelect.value = models[0];
        }
        var kind = data.source === "api" ? "ok" : "warn";
        var text = data.message || (models.length + " modelo(s) detectados.");
        setStatus(text, kind);
      })
      .catch(function (error) {
        setStatus("No se pudo contactar con el panel: " + error.message, "error");
      })
      .then(function () {
        testBtn.disabled = false;
        testBtn.classList.remove("is-loading");
        testBtn.textContent = original;
      });
  });

  form.addEventListener("submit", function (event) {
    if (!model.value && modelSelect.value) model.value = modelSelect.value;
    if (!model.value) {
      event.preventDefault();
      setStatus("Indica el modelo o prueba la conexión para elegirlo.", "error");
      model.focus();
    }
  });
})();
