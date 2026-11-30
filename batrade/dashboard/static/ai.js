/* Recomendaciones IA en /devices/<id>.
 * Renderiza Markdown de forma segura: nada de innerHTML; cada token se crea con
 * createElement/textContent para que la respuesta del modelo no pueda inyectar
 * HTML ni ejecutar scripts.
 */
(function () {
  "use strict";

  var button = document.getElementById("ai-recommend");
  if (!button) return;
  var panel = document.getElementById("ai-panel");
  var content = document.getElementById("ai-content");
  var status = document.getElementById("ai-status");
  var tokenInput = document.querySelector('input[name="csrf"]');
  var csrf = tokenInput ? tokenInput.value : "";

  function appendInline(parent, text) {
    var parts = String(text).split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
    parts.forEach(function (part) {
      if (part.startsWith("**") && part.endsWith("**") && part.length > 4) {
        var strong = document.createElement("strong");
        strong.textContent = part.slice(2, -2);
        parent.appendChild(strong);
      } else if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
        var code = document.createElement("code");
        code.textContent = part.slice(1, -1);
        parent.appendChild(code);
      } else if (part) {
        parent.appendChild(document.createTextNode(part));
      }
    });
  }

  function renderMarkdown(text, root) {
    root.textContent = "";
    var lines = String(text || "").replace(/\r\n/g, "\n").split("\n");
    var list = null;
    var listTag = "";
    var inCode = false;
    var codeLines = [];

    function closeList() {
      list = null;
      listTag = "";
    }

    function closeCode() {
      if (!inCode) return;
      var pre = document.createElement("pre");
      var code = document.createElement("code");
      code.textContent = codeLines.join("\n");
      pre.appendChild(code);
      root.appendChild(pre);
      inCode = false;
      codeLines = [];
    }

    lines.forEach(function (line) {
      var trimmed = line.trim();
      if (trimmed.startsWith("```")) {
        if (inCode) closeCode();
        else {
          closeList();
          inCode = true;
          codeLines = [];
        }
        return;
      }
      if (inCode) {
        codeLines.push(line);
        return;
      }
      if (!trimmed) {
        closeList();
        return;
      }
      var heading = trimmed.match(/^(#{1,4})\s+(.+)$/);
      if (heading) {
        closeList();
        var h = document.createElement(heading[1].length <= 2 ? "h3" : "h4");
        appendInline(h, heading[2]);
        root.appendChild(h);
        return;
      }
      var bullet = trimmed.match(/^[-*]\s+(.+)$/);
      if (bullet) {
        if (listTag !== "ul") {
          closeList();
          list = document.createElement("ul");
          listTag = "ul";
          root.appendChild(list);
        }
        var li = document.createElement("li");
        appendInline(li, bullet[1]);
        list.appendChild(li);
        return;
      }
      var numbered = trimmed.match(/^\d+[.)]\s+(.+)$/);
      if (numbered) {
        if (listTag !== "ol") {
          closeList();
          list = document.createElement("ol");
          listTag = "ol";
          root.appendChild(list);
        }
        var oli = document.createElement("li");
        appendInline(oli, numbered[1]);
        list.appendChild(oli);
        return;
      }
      closeList();
      var paragraph = document.createElement("p");
      appendInline(paragraph, trimmed);
      root.appendChild(paragraph);
    });
    closeCode();
    closeList();
  }

  button.addEventListener("click", function () {
    if (button.disabled) return;
    var original = button.textContent;
    button.disabled = true;
    button.classList.add("is-loading");
    button.textContent = "consultando…";
    panel.hidden = false;
    content.textContent = "";
    status.textContent = "Consultando al modelo…";
    status.className = "muted small";

    fetch(button.getAttribute("data-url"), {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "X-CSRF": csrf,
        "Accept": "application/json"
      }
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
          status.textContent = data.error || "No se pudieron generar recomendaciones.";
          status.className = "muted small error";
          return;
        }
        renderMarkdown(data.recomendacion, content);
        status.textContent = (data.provider || "") + "/" + (data.model || "") +
          " · orientativo, verificar siempre";
        status.className = "muted small";
      })
      .catch(function (error) {
        status.textContent = "No se pudo contactar con el panel: " + error.message;
        status.className = "muted small error";
      })
      .then(function () {
        button.disabled = false;
        button.classList.remove("is-loading");
        button.textContent = original;
      });
  });
})();
