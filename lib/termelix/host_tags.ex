defmodule Termelix.HostTags do
  @moduledoc """
  The instance-wide list of predefined host tags (upstream #1548). Host editors offer them as
  suggestions in the tag input. Tags stay free text: a host can carry any tag, and changing this
  list does not change the tags on any host.

  Stored as a JSON array in the `settings` row `host_tag_catalog`, the key upstream uses, so the
  value carries over from an upstream database. Reads go through the `Termelix.Settings` cache.
  """

  alias Termelix.Settings

  @key "host_tag_catalog"
  @max_tags 500
  @max_length 100

  @doc "The predefined tags, in the order the admin saved them."
  @spec list() :: [String.t()]
  def list do
    case Settings.get_value(@key) do
      nil -> []
      value -> decode(value)
    end
  end

  @doc """
  Replace the predefined tags. Each tag is trimmed and duplicates are dropped (first one wins).

  Returns `{:error, message}` for anything other than a list of at most #{@max_tags} non-empty
  strings of at most #{@max_length} characters without a comma. Host tags are stored as one
  comma-joined string, so a tag with a comma would come back as two tags.
  """
  @spec replace(term()) :: {:ok, [String.t()]} | {:error, String.t()}
  def replace(tags) do
    if valid?(tags) do
      normalized = tags |> Enum.map(&String.trim/1) |> Enum.uniq()
      Settings.put_value(@key, Jason.encode!(normalized))
      {:ok, normalized}
    else
      {:error,
       "Expected up to #{@max_tags} non-empty tags of at most #{@max_length} characters, " <>
         "without commas"}
    end
  end

  defp valid?(tags) when is_list(tags) and length(tags) <= @max_tags,
    do: Enum.all?(tags, &valid_tag?/1)

  defp valid?(_tags), do: false

  defp valid_tag?(tag) when is_binary(tag) do
    trimmed = String.trim(tag)
    trimmed != "" and String.length(trimmed) <= @max_length and not String.contains?(trimmed, ",")
  end

  defp valid_tag?(_tag), do: false

  # Upstream's `parseCatalog`: anything that is not a JSON array of strings reads as no tags.
  defp decode(value) do
    case Jason.decode(value) do
      {:ok, list} when is_list(list) -> Enum.filter(list, &is_binary/1)
      _ -> []
    end
  end
end
