import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { BrandMark, Wordmark } from "../../brand";
import { baseOS } from "./Overview";

describe("baseOS", () => {
  it("shows only the base system of a HardlineOS image (decision 570)", () => {
    expect(baseOS("HardlineOS on Debian GNU/Linux 13 (trixie)")).toBe("Debian GNU/Linux 13 (trixie)");
  });
  it("leaves older images' and other names alone", () => {
    expect(baseOS("Debian GNU/Linux 13 (trixie)")).toBe("Debian GNU/Linux 13 (trixie)");
    expect(baseOS("")).toBe("");
    expect(baseOS(undefined)).toBeUndefined();
  });
});

describe("brand", () => {
  it("uses the HardlineOS assets", () => {
    render(
      <>
        <Wordmark />
        <BrandMark size={18} label="HardlineOS menu" />
        <BrandMark size={40} label="Big mark" />
      </>,
    );
    expect(screen.getByAltText("HardlineOS").getAttribute("src")).toBe("/brand/hardlineos-wordmark.svg");
    expect(screen.getByAltText("HardlineOS menu").getAttribute("src")).toBe("/brand/hardlineos-mark-small.svg");
    expect(screen.getByAltText("Big mark").getAttribute("src")).toBe("/brand/hardlineos-mark.svg");
  });
});
