import { Collection } from "tinacms";

const Categories: Collection = {
  name: "categories",
  label: "Category Pages",

  path: "content/categories",
  format: "md",

  match: {
    exclude: "_index",
  },

  fields: [
    {
      type: "string",
      name: "title",
      label: "Title",
      isTitle: true,
      required: true,
    },
    {
      type: "string",
      name: "seo_title",
      label: "Title for Google (50-60 characters, with | HackITA)",
    },
    {
      type: "string",
      name: "hero_title",
      label: "Visible title (H1)",
    },
    {
      type: "string",
      name: "image_alt",
      label: "Image description",
    },
    {
      type: "string",
      name: "tutti_label",
      label: "Link to all its articles",
    },
    {
      type: "string",
      name: "focus",
      label: "Focus",
    },
    {
      type: "string",
      name: "struttura",
      label: "Structure",
    },
    {
      type: "string",
      name: "url",
      label: "Address",
    },
    {
      type: "number",
      name: "weight",
      label: "Order",
      required: false,
    },
    {
      type: "string",
      name: "description",
      label: "Description",
      ui: {
        component: "textarea",
      },
    },
    {
      type: "image",
      name: "image",
      label: "Category Image",
    },
    {
      type: "string",
      name: "tags",
      label: "Tags",
      list: true,
    },
    {
      type: "string",
      name: "subcategories",
      label: "Subcategories",
      list: true,
    },
    {
      type: "rich-text",
      name: "body",
      label: "Text",
      isBody: true,
    },
  ],
};

export default Categories;