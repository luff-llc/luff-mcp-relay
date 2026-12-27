/// What a chat sees of Stockpea before anyone signs in: five of the tools a device lists, as `stockpea mcp` lists them,
/// but for the two that suggest: here they say that the person accepts. The device's own list replaces them after sign-in.
import type { ChatStart } from './start.js';

export const STOCKPEA_START: ChatStart = {
  instructions:
    'Stockpea keeps a household’s groceries, shopping list, receipts and meals in the person’s own library. ' +
    'Every tool needs that library: they connect it once, from the Stockpea app. A tool that adds or saves leaves a suggestion, which the person accepts in Stockpea.',
  before: [
    { name: 'look_in_kitchen', title: 'Look in the kitchen',
      description: 'Lists the groceries at home with their place, stock level, amount and dates. `askFirst` names food that may make someone ill, past its days or of unknown age: suggest no meal with it before you have said so and asked the person since when it is there.',
      inputSchema: { type: 'object', properties: {
        search: { type: 'string', description: 'Only groceries with this in their name', minLength: 1, maxLength: 200 },
        place: { type: 'string', enum: ['fridge', 'pantry', 'freezer'], description: 'Only this place' },
      }, additionalProperties: false },
      annotations: { title: 'Look in the kitchen', readOnlyHint: true, destructiveHint: false, openWorldHint: false } },
    { name: 'see_shopping_list', title: 'See the shopping list',
      description: 'Lists what is still to get and what is in the basket already.',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false },
      annotations: { title: 'See the shopping list', readOnlyHint: true, destructiveHint: false, openWorldHint: false } },
    { name: 'what_to_get_at_store', title: 'See what to get at a store',
      description: 'For a trip to a store or a kind of store: what is needed and sold there, what is needed from elsewhere, what is on its way, and what is often bought there.',
      inputSchema: { type: 'object', properties: {
        store: { type: 'string', description: 'The store in the person\'s words, such as "Weee" or "a Chinese grocery store"', minLength: 1, maxLength: 200 },
        days_ahead: { type: 'integer', minimum: 0, maximum: 365, description: 'How far ahead to count what will run out; 14 when left out' },
      }, required: ['store'], additionalProperties: false },
      annotations: { title: 'See what to get at a store', readOnlyHint: true, destructiveHint: false, openWorldHint: false } },
    { name: 'add_to_list', title: 'Add to the shopping list',
      description: 'Suggests things for the shopping list; they are on it once the person accepts in Stockpea. One that is on it already is not added again. Only for what the person said or asked for; an idea of your own is offered in words first.',
      inputSchema: { type: 'object', properties: {
        items: { type: 'array', items: { type: 'object', properties: { name: { type: 'string', description: 'What to buy', minLength: 1, maxLength: 200 }, quantity: { type: 'string', description: 'How much', minLength: 1, maxLength: 60 } }, required: ['name'] }, minItems: 1, maxItems: 30, description: 'The things, 30 at most' },
      }, required: ['items'], additionalProperties: false },
      annotations: { title: 'Add to the shopping list', readOnlyHint: false, destructiveHint: false, openWorldHint: false } },
    { name: 'save_receipt', title: 'Save a receipt',
      description: "Suggests keeping the text of a receipt, line by line with prices; it is kept once the person accepts in Stockpea, for the household's Stockpea agent to match to the list. What is kept ends above the total: the total and how it was paid are left out on purpose. The answer has the text that was kept. A photo has to be read into text first. Only for what the person said or asked for; an idea of your own is offered in words first.",
      inputSchema: { type: 'object', properties: {
        text: { type: 'string', description: "The receipt's text, as printed", minLength: 1, maxLength: 60000 },
        day: { type: 'string', pattern: '^\\d{4}-\\d{2}-\\d{2}$', description: 'The day on the receipt; today when left out, YYYY-MM-DD' },
      }, required: ['text'], additionalProperties: false },
      annotations: { title: 'Save a receipt', readOnlyHint: false, destructiveHint: false, openWorldHint: false } },
  ],
};
