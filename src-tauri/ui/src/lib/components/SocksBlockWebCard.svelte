<script lang="ts">
  /** The top-level `socks_block_web` toggle of a Proxy or Tunnel. */
  interface Props {
    checked: boolean;
    onToggle: (enabled: boolean) => void;
  }

  let { checked, onToggle }: Props = $props();

  const uid = $props.id();
</script>

<section class="card" aria-labelledby={`${uid}-socks-web`}>
  <h2 id={`${uid}-socks-web`}>SOCKS web blocking</h2>
  <label class="check">
    <input type="checkbox" {checked} onchange={(e) => onToggle(e.currentTarget.checked)} />
    Block HTTP/HTTPS traffic over SOCKS
    <small class="muted">rejects plaintext HTTP and HTTPS over SOCKS4/5, with or without MITM enabled</small>
  </label>
</section>
