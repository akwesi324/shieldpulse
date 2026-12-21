import { mountStage } from './scene.js';

/* The overview is redrawn often, so there is one canvas and it moves into whichever copy is on the page. */
const canvas = document.createElement('canvas');
let stop = null;
customElements.define('pulse-shield', class extends HTMLElement {
  connectedCallback() { this.replaceChildren(canvas); stop ??= mountStage(canvas); }
});
