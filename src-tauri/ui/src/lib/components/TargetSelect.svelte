<script lang="ts">
  import {
    formatTargetLabel,
    isKnownProfileOption,
    type ProfileOptionGroup,
    type TunnelLike,
    type UpstreamProfileLike,
  } from "../routingRows";

  interface Props {
    value: string;
    groups: readonly ProfileOptionGroup[];
    /** For labelling a value that is not among the options. */
    tunnels: readonly TunnelLike[];
    profiles: readonly UpstreamProfileLike[];
    ariaLabel?: string;
    invalid?: boolean;
    onchange: (value: string) => void;
  }

  let { value, groups, tunnels, profiles, ariaLabel, invalid = false, onchange }: Props = $props();

  const known = $derived(isKnownProfileOption(value, groups));
</script>

<select
  aria-label={ariaLabel}
  aria-invalid={invalid || undefined}
  {value}
  onchange={(e) => onchange(e.currentTarget.value)}
>
  {#if !known}
    <option {value}>{value ? formatTargetLabel(value, tunnels, profiles) : "(none)"}</option>
  {/if}
  {#each groups as group (group.label)}
    <optgroup label={group.label}>
      {#each group.options as opt (opt.value)}
        <option value={opt.value}>{opt.label}</option>
      {/each}
    </optgroup>
  {/each}
</select>
