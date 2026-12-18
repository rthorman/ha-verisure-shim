class VerisureShimArmCard extends HTMLElement {
  setConfig(config) {
    this.config = config;
    this.replaceChildren();
    const card = document.createElement("ha-card");
    const form = document.createElement("form");
    form.style.cssText = "display:grid;gap:12px;padding:16px";
    const label = document.createElement("label");
    label.textContent = "Alarm PIN";
    this.pin = document.createElement("input");
    this.pin.id = "alarm-pin";
    this.pin.type = "password";
    this.pin.inputMode = "numeric";
    this.pin.autocomplete = "off";
    this.pin.pattern = "[0-9]{4,8}";
    this.pin.maxLength = 8;
    this.pin.required = true;
    this.pin.disabled = true;
    this.pin.style.cssText = "max-width:12rem;padding:8px;font-size:1rem";
    label.htmlFor = this.pin.id;
    this.button = document.createElement("button");
    this.button.type = "submit";
    this.button.textContent = "Arm Away";
    this.button.disabled = true;
    this.button.style.cssText = "justify-self:start;padding:8px 14px";
    this.message = document.createElement("div");
    this.message.setAttribute("role", "status");
    form.append(label, this.pin, this.button, this.message);
    card.append(form);
    this.append(card);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (this.button.disabled) return;
      const pin = this.pin.value;
      this.pin.value = "";
      this.pending = true;
      this.updateAvailability();
      this.message.textContent = "Waiting for Verisure…";
      try {
        const result = await this.hassInstance.callApi(
          "POST", `verisure_shim/arm_away/${encodeURIComponent(this.config.entry_id)}`, {pin},
        );
        this.message.textContent = result.message;
      } catch (error) {
        this.message.textContent = error?.body?.message ?? "Could not confirm arming. Check the alarm status.";
      } finally {
        this.pending = false;
        this.updateAvailability();
      }
    });
    this.updateAvailability();
  }

  set hass(hass) {
    this.hassInstance = hass;
    this.updateAvailability();
  }

  updateAvailability() {
    if (!this.button || !this.hassInstance) return;
    const states = this.hassInstance.states;
    const disarmed = states[this.config.alarm]?.state === "disarmed";
    const ready = states[this.config.readiness]?.state === "ready";
    this.button.disabled = this.pin.disabled = Boolean(
      location.protocol !== "https:" || this.pending || !this.hassInstance.user.is_admin || !disarmed || !ready,
    );
  }
}

customElements.define("verisure-shim-arm-card", VerisureShimArmCard);
